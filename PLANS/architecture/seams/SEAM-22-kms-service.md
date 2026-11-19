# SEAM-22 nv-stx-kms key authority, state and recovery

| Field | Value |
|---|---|
| Seam ID / slug / code | SEAM-22 / kms-service / KMS |
| Version | 1.0 (frozen at M0, 6 November 2026, D20 batch) |
| Status | Frozen at 1.0 (M0, 6 November 2026, D20 batch): [ARCH] items are architecture decisions; [PROPOSED] items are the frozen contract; a decision not yet taken carries its Interim default (§12) |
| Date | 4 November 2026 |
| Guarding skill | `.claude/skills/nv-stx-seam-kms-service/SKILL.md` |
| nv-stx services and tools involved | **nv-stx-kms** (owner: the key authority on dedicated BF3/BF4 cards (`bluefield` profile; `generic-host`: §3.25); serves `nvkms/1` to clients, `nvkms-peer/1` to its peers and `KmsAdmin` only over the local SCC from its card's nv-stx-agent (no administration listener); holds the state store, seal state, escrow, custody providers and the K1 audit stream). **nv-stx-storage** (main lease client through SEAM-15; source of `KeyRetentionClearance` through the kernel (SEAM-06); runs rewrap jobs and reports their progress; never holds roots). **nv-stx-lb** (lease client only for configured ingress key purposes, default none; never receives storage DEKs). **nv-stx-agent** with its built-in management host (on a KMS card: hardening preflight, supervision, the service control channel (SCC) that relays `KmsAdmin`, member-local routes for status and unseal shares; on the cluster-authority card: CP-023 dispatch of `S/key-providers`, `N/keys`, `N/key-policies`; renders the key-authority descriptor for clients; never holds key material and never depends on the KMS to run). **nv-stx-verifier** (admits KMS cards and members, issues `kms`-plane certificates and each member's `svc` leaf (role `kms`) used only as a `verifier.api` client and (0.8) the K1 `audit-seal` signer, signs admission decisions the KMS checks at every grant, publishes the revocation feed the KMS ingests, receives peer evidence; holds no key-custody credential; never approves its own requester). **nv-stx-console** (distributes the signed KMS release; registers KMS cards; never relays unseal shares or recovery secrets and never receives keys). **Extension host and trusted providers** (CP-022 adapters are linked statically into nv-stx-kms only; CP-011, CP-009, CP-019, CP-005 consume keys only through SEAM-15 handles). **Isolated plugin workers** (no route to the KMS, no key, handle or lease). **nv-stxctl** (the `keys` command group, generated from the SEAM-17 routes plus the hand-written `keys unseal-share submit` and `keys officer receive-share` (SEAM-17 §3.24.2); it reaches KMS administration only through SEAM-17 management routes with the generated client: fleet status, member join/remove, officer share receipt and submission from a file descriptor or TTY, approvals, backups, recovery tests; never prints secrets). **nv-stx-plugin** and **pdk-mcp** (deploy a colocated development KMS only when a selected test needs it, hold the development officer share in the workstation session, run named KMS faults, strip secrets from bundles). Third parties: external HSM/KMS (optional custody behind CP-022), TPM (optional bootstrap), NVIDIA platform (secure boot, restricted host mode, BMC/RShim controls, SPDM evidence; DOCA crypto is not used by the KMS in M1), TiKV/PD (explicitly not a KMS dependency), independent backup destination for KMS bundles |
| Owning crates | `crates/nv-stx-kms-core` (L4, `restricted(secret_memory)`: authority, hierarchy, lineages, policy and lease decisions, revocation, state store, consensus adapter and `nvkms-peer/1`, seal/escrow/unseal, bootstrap, custody trait `CustodyProvider`/`ProviderOperation`, admin handlers, approvals, destruction guards, backup/restore, audit, status); `services/nv-stx-kms` (binary: listeners, SCC client, configuration); `providers/cp-022-kms-adapters` (custody provider implementations, static into nv-stx-kms only; depends on `nv-stx-kms-core` through module `custody` only, the SEAM-01 §3.3 `layers.toml` `[kms-providers]` edge); module `crates/nv-stx-kms-proto/src/admin.rs` (`KmsAdmin` message types; crate owned by SEAM-15, module owned by this seam, OD-KMS-01) |
| Consuming crates/services | `services/nv-stx-agent` (SCC relay, member-local routes, hardening preflight, status), `providers/cp-023-admin` (cluster key routes), `tools/nv-stxctl`, `crates/nv-stx-kms-client` (relies on the server obligations of §3.10), `services/nv-stx-storage`, `services/nv-stx-lb` (through SEAM-15), `services/nv-stx-verifier` (peer evidence, feed), `crates/nv-stx-kernel` (`keys` module; `KeyRetentionClearance` issue; `resources::audit` sealer and forwarder run for the K1 stream, §3.23), `crates/nv-stx-locks` (clearance types), `crates/nv-stx-backup` (key-version dependencies of data backups, SEAM-24), `crates/nv-stx-identity` (decision verification, `kms`-plane certificates), `crates/nv-stx-auth` (authorization assertions, roles), `crates/nv-stx-telemetry` (K1 audit envelope, `AuditBatch` v1 layout, metrics), `crates/nv-stx-config` (service config schema), `crates/nv-stx-topology` (voter placement), `crates/nv-stx-mgmt-api` (route types), `tools/nv-stx-plugin`, `tools/pdk-mcp`, `crates/nv-stx-testkit` |
| Machine-readable schemas | the `kms.*` rows (codes `0x0004xxxx`, `owner_seam = SEAM-22`) that this seam contributes to SEAM-18's `schemas/telemetry/audit-kinds.v1.toml` (no per-seam kind file, SEAM-18 §3.6) |
| Planned schemas (created with the code that first needs them) | `schemas/records/kms/families.v1.toml` (state-store family registry and key layouts), `schemas/records/kms/records.v1.md` (DM-CBE struct codes and fields of every record), `schemas/records/kms/contexts.v1.md` (`NXK1` wrap/seal/escrow/store contexts), `schemas/records/kms/escrow.v1.md` (`shamir-gf256-v1`), `schemas/records/kms/unseal-manifest.v1.md`, `schemas/records/kms/backup-bundle.v1.md`, `schemas/records/kms/fixtures/` (golden records, contexts, bundles), `schemas/rpc/kms/v1/admin.proto` (`KmsAdmin`), `schemas/rpc/kms/v1/peer.proto` (`nvkms-peer/1`), `schemas/rpc/kms/peer-features.toml`, `schemas/errors/kms.v1.toml` (SEAM-20 domain `0x16`), `schemas/telemetry/kms-audit-details.v1.json` (the `details_schema` of the KMS kinds), `schemas/config/kms-service.v1.schema.json` (all to be created) |
| Architecture sources | MVP header L6; §1 (L10, L26, L30, L40, L42, L48); §2 (L56); §3 (L80, L135-L145, L165, L169, L187, L218, L224-L236, L252, L258-L282); §4 (L290, L302, L326, L333, L339, L347, L349); §6 (L389, L411-L419, L428, L464); §7 (L545, L554, L556); §10 (L617, L631, L637-L657, L661-L743); §12 (L868); §14 (L1001-L1013); §15 (L1023, L1027, L1067, L1073, L1075); §16 (L1091, L1095, L1097, L1195); §17 (L1197-L1209); §18 (L1261, L1266, L1291, L1297, L1302, L1319-L1325, L1342, L1364); §19 (L1408); §20 (L1418, L1437, L1477, L1483, L1501); §21 (L1554-L1580); §22 (L1610, L1642-L1646); §23 (L1682, L1700, L1704). ADMIN L21, L46, L87, L150, L239, L315-L320, L336, L344. COV L46, L47, L54, L64, L91, L122, L140, L223, L228. CPD L25, L59, L61, L162, L178, L249, L250, L275. CONF L17, L38, L50, L54, L67, L163, L216-L227, L264-L282, L320, L326, L459-L460, L505. MKT L48, L84-L86, L125, L173, L244, L247, L392, L483-L485, L529, L549, L669, L681-L685, L735, L754, L760. PDE L31, L35, L58, L64, L68, L139-L155. DIST L51, L57. NVI L91, L99, L129. CHECK L9, L100, L139, L243-L248. FUTURE-FEATURES L205-L206. FUTURE-AI-DATA-CENTER-PLAN L195 |

## 1 Purpose and boundary

This seam is the **server side of `nv-stx-kms`**: what the key authority is, what it stores, how its members agree,
how it is sealed and recovered, how it is administered and what it promises every client. SEAM-15 owns the client
contract (`KeyProvider`) and the `nvkms/1` wire format; this seam owns the implementation behind the wire and every
other contract the KMS has: its peers, its administrators, its officers, its custody providers, its backups and its
audit stream.

[ARCH] Namespace key authority, algorithm policy, provider adapters, rotation and revocation live in the
independently supervised Rust `nv-stx-kms` service (MVP §4 L290). It is a stateful key authority with PQ
connections, policy/lease enforcement, key generation/wrapping/rotation/revocation and independent recovery, on
dedicated BF3/BF4 production cards, with an optional external HSM/KMS provider (MVP §3 L165) (`bluefield` profile; `generic-host`: §3.25). It runs as a shared
fleet on separate production cards, never a card or service instance per namespace (MVP §1 L10; §10 L667; CONF §5.4
L225).

**The first property of this seam is that it is optional.** [ARCH] The KMS runs only for deployments selecting
key-using features; a configuration with no data-key dependency runs no KMS, and device admission and service/TLS
identity stay in the independent control plane (MVP §3 L218; §10 L663; MKT L86; CPD L61, L162; MVP §18 L1342). A
key-service outage affects only operations that need unavailable keys, never unrelated raw-object I/O (MVP §10 L663).

**What crosses this seam**

| # | Item | Direction | Detail |
|---|---|---|---|
| 1 | Key-release decisions and leased material answering `nvkms/1` (the obligations SEAM-15 §3.13 lists) | KMS → lb/storage | §3.10 |
| 2 | State-store commands, snapshots and peer unseal transfers (`nvkms-peer/1`) | KMS member ↔ KMS member | §3.12-§3.14 |
| 3 | Signed admission decisions, trust bundle, revocation feed; KMS peer evidence | verifier → KMS; KMS → verifier | §3.10, §3.13 |
| 4 | `KmsAdmin` requests and results, approvals | KMS card's nv-stx-agent (`agent.mgmt`, then the local SCC) ↔ KMS; routes via SEAM-17 | §3.19 |
| 5 | Officer recovery shares, unseal ceremonies, recovery tests | officer (nv-stxctl) → agent on the KMS card → KMS | §3.14 |
| 6 | `ProviderOperation` calls to custody providers and the KMS-to-HSM hop | nv-stx-kms-core ↔ CP-022 ↔ external HSM/KMS | §3.17 |
| 7 | `KeyRetentionClearance` and backup-dependency facts | kernel (SEAM-06) and SEAM-24 → KMS | §3.20 |
| 8 | KMS backup bundles and their restore | KMS → operator / independent destination → KMS | §3.21 |
| 9 | K1 audit events (exact `nvstx.audit.v1` bytes) and sealed SEAM-18 `AuditBatch` v1 batches, namespace-private metrics, fleet/member status | KMS → SEAM-18 kernel forwarder, agent | §3.23 |
| 10 | Card hardening record, readiness, drain | agent ↔ KMS | §3.3, §3.16 |

**Explicit non-goals (owned elsewhere)**

| Topic | Owner |
|---|---|
| `KeyProvider` trait, `nvkms/1` frames, `HELLO`, method codes, `KeyStatus`, `KeyRef v1`, `WrapContext v1`, wrap-alg/purpose/sig-alg registries, client cache and lease state machine | SEAM-15 KEY |
| ID kind table, `ProfileRef` registry (custody and transport profile IDs), DM-CBE/1, AAD prefix `NXA1` | SEAM-02 DM |
| Device evidence, admission decisions, `kms`/`svc` certificate profiles, revocation feed, trust domains (`prod`/`dev-<id>`) | SEAM-13 ID |
| Listener IDs/ports (`kms.client` 7460, `kms.peer` 7461, `kms.local`), network planes, management separation on KMS cards | SEAM-12 NET |
| Route spellings, SCC framing, OpenAPI, `nv-stxctl` flag conventions | SEAM-17 MGT |
| Role catalogue (`namespace.key-admin`, `system.security-admin`, ...) and authorization assertions | SEAM-14 AUZ |
| KMS member voter placement evaluation (`VoterGroupKind::KmsMembers`) | SEAM-11 TOP |
| Process model, systemd units, uids, on-card paths, resource presets, card hardening record format | SEAM-19 DEP |
| Audit envelope, stream classes, metric naming rules | SEAM-18 TEL |
| Retention, Object Lock, `KeyRetentionClearance` issue rules, trusted time | SEAM-06 LK |
| Data backups and their key envelopes, restore staging, protection ledger | SEAM-24 BAK |
| Envelope bytes in records | SEAM-04 PF |
| Error taxonomy and surface mapping | SEAM-20 ERR |
| DOCA crypto shim conventions (if ever used by the KMS) | SEAM-10 FFI (OD-FFI-12) |
| Ownership of NVIDIA platform resources on the KMS card (BMC, firmware lifecycle) | SEAM-26 NVP |

## 2 Parties and responsibilities

| Party | Role | Must | Must not |
|---|---|---|---|
| `nv-stx-kms` | Key authority on dedicated BF3/BF4 cards (`bluefield` profile; `generic-host`: §3.25) | Authorize key use, issue bounded namespace/purpose leases, manage wrapping/signing keys and rotation, record durable audit [ARCH] (MVP §10 L663); apply the §3 admission/identity/authorization contract to every unseal and key-release decision, including peer admission [ARCH] (MVP §10 L663; §3 L269); commit key-version changes, authorization/revocation generations and destruction intent through quorum before acknowledgment [ARCH] (MVP §10 L676); keep state recoverable without S3, TiKV/PD, the console or its own key [ARCH] (MVP §10 L678) | Carry object bytes or join the RDMA fabric [ARCH] (MVP §10 L663, L682); release roots to lb/storage [ARCH] (MVP §3 L276; §10 L643); renew from a minority or stale leader [ARCH] (MVP §10 L676); load tenant native code [ARCH] (MVP §4 L302); issue service identities [ARCH] (MVP §10 L663) |
| `nv-stx-storage` | Lease client; kernel clearance issuer | Request keys only for selected features through SEAM-15 [ARCH] (ADMIN §9.4 L316); issue `KeyRetentionClearance` only when no retained, held or backup-pinned record depends on a key version (SEAM-06 §3.18) [PROPOSED]; report rewrap progress [PROPOSED] | Hold root-provider credentials or bypass KMS policy [ARCH] (MVP §4 L290); call the KMS on the raw path [ARCH] (MVP §10 L631) |
| `nv-stx-lb` | Lease client for configured ingress purposes only | Use the same SEAM-15 client and transport profile | Acquire storage DEKs [ARCH] (MVP §10 L708); hold root credentials [ARCH] (MVP §18 L1321) |
| `nv-stx-agent` + management host | Supervisor and management router on KMS cards; CP-023 host on the cluster authority | Preflight the card hardening record before starting `nv-stx-kms` (SEAM-19) [PROPOSED]; relay `KmsAdmin` over the SCC with the authenticated principal [PROPOSED]; serve member-local status and unseal routes without TiKV/CP-023 [ARCH basis] (ADMIN §9.4 L320); never report an absent or unused data-KMS as unhealthy [ARCH] (MVP §15 L1027), using the status value `not_used` [PROPOSED] | Depend on the data-KMS to run [ARCH] (ADMIN §1.1 L21; MVP §20 L1418); log, store or echo unseal shares [ARCH] (MVP §10 L678); return secret key bytes [ARCH] (MVP §15 L1075) |
| `nv-stx-verifier` | Admission authority for KMS cards, members and clients | Validate device evidence and associate service identities with devices and roles [ARCH] (MVP §3 L169); receive KMS peer evidence and bootstrap checks and return signed scoped admission results [ARCH] (MVP §3 L144-L145); admit KMS members together with already trusted peers and an independently authorized security-administrator bootstrap [ARCH] (MVP §3 L274) | Hold key-custody credentials or state [ARCH] (MVP §3 L169, L274); approve its own requester [ARCH] (MVP §3 L274; NVI L91) |
| `nv-stx-console` | Registry and package distribution | Ship signed `nv-stx-kms` releases and CP-022 (SEAM-23); register KMS cards | Grant data keys through registration [ARCH] (PDE L31); relay recovery secrets or show them in responses [ARCH] (MVP §10 L678); be required for KMS recovery [ARCH] (MVP §10 L678) |
| Extension host, CP-022 adapters | Custody providers inside the KMS boundary | Run inside nv-stx-kms only [ARCH] (MVP §4 L290; §20 L1477); enumerate capabilities at enrollment/startup [ARCH] (MVP §10 L732); keep per-namespace credentials, sessions, handles, trust state and caches [ARCH] (MVP §10 L732) | Create new release policy or expose root material [ARCH] (MVP §20 L1501; CPD L162) |
| Trusted providers CP-009, CP-011, CP-019, CP-005 | Indirect consumers through SEAM-15 typed handles | Use keys only through the kernel `keys` module (SEAM-15) | Talk to the KMS admin path or hold a lease of their own [PROPOSED] |
| Isolated plugin workers | None | — | Receive keys, handles, leases, KMS sockets or root KMS credentials [ARCH] (MKT §9 L392; MKT §5 L173) |
| `nv-stxctl` | Operator tool for the `keys` group; reaches KMS administration only through SEAM-17 management routes with the generated client | Read shares and secrets only from a TTY without echo or a file descriptor [ARCH] (MVP §10 L678); show negotiated transport and hardware custody separately [ARCH] (MVP §15 L1075) | Accept a secret as an argument; print or log shares [ARCH] (MVP §10 L678) |
| `nv-stx-plugin`, `pdk-mcp` | Development tooling | Start a data KMS only when a selected test needs it, with dedicated development keys [ARCH] (PDE §2 L35); strip secrets from bundles [ARCH] (MKT L549) | Attach production key stores to a development workspace [ARCH] (PDE §3 L58) |
| Security administrator (human) | Independent bootstrap and approval authority | Authorize authority genesis and member admission [ARCH] (MVP §3 L274); authorize reference/policy changes [ARCH] (MVP §15 L1073) | Bypass admission through local login or break-glass [ARCH] (MVP §15 L1073) |
| KMS administrator, unseal officers, namespace key administrators (humans) | Fleet operation, recovery quorum, namespace key policy | Operate within the trusted-administrator boundary [ARCH] (MVP §10 L665); form the configured approval quorum for recovery/unseal [ARCH] (MVP §10 L678) | Combine key and storage administration [ARCH] (MVP §10 L667; §18 L1321); approve their own destructive requests [PROPOSED] |
| External HSM/KMS | Optional custody | Keep roots inside the HSM; use its protected HA/backup process [ARCH] (MVP §10 L643, L680); stay a declared integration behind CP-022, never a hidden replacement for nv-stx-kms [ARCH] (PDE §2 L35; MVP §10 L686) | Be contacted by lb/storage [ARCH] (MVP §4 L290); have keys extracted into a Raft log [ARCH] (MVP §10 L680) |
| TPM | Optional bootstrap assist | Protect a member-local bootstrap secret only after verified production support, a measured unseal policy, independent replacement-card recovery and a pinned supported release and recovery behaviour [ARCH] (MVP §10 L673, L694) | Hold the only recovery copy [ARCH] (MVP §10 L678); be presented as isolating running keys from the trusted OS [ARCH] (MVP §10 L673) |
| NVIDIA platform | Card integrity controls | Provide secure boot, restricted host mode, BMC/RShim/debug controls and SPDM evidence, each qualified in M0 for the exact SKU, BSP/DOCA release and firmware (mode names, settings and evidence formats are not specified here) [ARCH] (MVP §10 L665, L686, L692, L693) | Be treated as key custody (DOCA AES-GCM/PKA) [ARCH] (MVP §10 L690-L691) |
| TiKV/PD | Not a party | — | Store KMS state or be needed for KMS recovery [ARCH] (MVP §10 L678) |
| HAProxy, identity providers, S3 clients | Not parties | — | Reach any KMS listener [PROPOSED] |

## 3 Contract

### 3.1 Crate layout and code tagging

```text
crates/nv-stx-kms-core/                # L4, card target, unsafe policy restricted(secret_memory) (SEAM-01)
  Cargo.toml                           # [package.metadata.nv-stx] seams-owned = ["SEAM-22"]
                                       #   seams-consumed = ["SEAM-02","SEAM-06","SEAM-11","SEAM-13","SEAM-14",
                                       #                     "SEAM-15","SEAM-18","SEAM-20","SEAM-24"]
  src/lib.rs                           # pub const SEAM_VERSION: &str = "0.1";
  src/authority.rs                     # AuthorityRecord, AuthorityEpoch, AuthorityPolicy (§3.8, §3.11); member custody admit_member / check_report (§3.25.1, 0.13)
  src/hierarchy.rs                     # KeyClass, generation, NXK1 contexts, internal wrap/seal (§3.5, §3.6)
  src/lineage.rs                       # KeyLineage, KeyVersion state machine (§3.7)
  src/domain.rs                        # NamespaceKeyDomain lifecycle (§3.8)
  src/policy.rs                        # KeyPolicy, decide_lease() (§3.9, §3.10)
  src/revocation.rs                    # revocation sequence, notices, admission floors (§3.11)
  src/state/{codec,families,records,machine,snapshot}.rs   # state store (§3.12)
  src/consensus/{engine,adapter,peer}.rs                   # library adapter and nvkms-peer/1 (§3.13)
  src/seal/{state,escrow,shamir,ceremony,peer_unseal,tpm}.rs   # §3.14
  src/bootstrap.rs                     # genesis and member join (§3.15)
  src/session.rs                       # server half of nvkms/1 session checks (§3.16)
  src/custody.rs                       # CustodyProvider, ProviderOperation, capabilities (§3.17); the only kms-core module CP-022 may use (SEAM-01 [kms-providers])
  src/records.rs                       # signed key/trust records (§3.18)
  src/admin/{handlers,approvals}.rs    # KmsAdmin handlers (§3.19)
  src/destroy.rs                       # destruction guards and teardown (§3.20)
  src/backup.rs                        # bundles, verify, restore (§3.21)
  src/dev.rs                           # colocated development profile (§3.22)
  src/audit.rs  src/status.rs          # §3.23
  src/secret_memory.rs                 # the only unsafe module: mlock, MADV_DONTDUMP, zeroize (OD-KEY-07)
services/nv-stx-kms/                   # L7 binary, #![forbid(unsafe_code)]
  src/main.rs  src/config.rs  src/scc.rs
  src/listeners/{client.rs,peer.rs,local.rs}   # no administration listener; KmsAdmin arrives over scc.rs (SEAM-12 INV-NET-36)
providers/cp-022-kms-adapters/         # static into nv-stx-kms only (SEAM-16 §3.19.3); depends on nv-stx-kms-core::custody only (SEAM-01 §3.3 [kms-providers])
  src/software.rs                      # local software custody on aws-lc-rs (default provider)
  src/tls.rs                           # rustls CryptoProvider restricted to admitted groups/suites
  src/pkcs11.rs                        # cryptoki >= 0.12.1, feature "pkcs11" (M2 qualification)
  src/kmip.rs  src/vendor_api.rs       # feature-gated, reserved until a provider is selected
crates/nv-stx-kms-proto/src/admin.rs   # KmsAdmin messages; SEAM-22-owned module (OD-KMS-01)
```

[ARCH] `nv-stx-kms-core` and CP-022 are linked only into `nv-stx-kms`; lb/storage link only the client and protocol
crates; the verifier never links key custody code (SEAM-01 INV-WS-19; MVP §4 L290; §3 L169). [PROPOSED] CP-022
implements `CustodyProvider` through the one provider → L4 edge SEAM-01 allows, `nv-stx-cp-022-kms-adapters` →
`nv-stx-kms-core`, listed in `schemas/workspace/layers.toml` `[kms-providers]` with `modules = ["custody"]` (SEAM-01
§3.3, CT-WS-37). `custody` re-exports every other kms-core type its signatures name (for example `KeyClass` from
`hierarchy`). It also re-exports the safe locked-memory types the `local-software` provider needs to hold roots in
locked, non-dumpable memory: from `secret_memory`, or from `nv-stx-secret-mem` once SEAM-15 OD-KEY-07 (b) is
confirmed. CP-022 therefore stays `forbid(unsafe_code)`, and its import paths do not change with OD-KEY-07.
`nv-stx-kms-core` never depends on a provider (SEAM-01 §3.3 L4 row), so the edge is acyclic. [PROPOSED]
nv-stx-agent links `nv-stx-kms-proto` (module `admin`, to relay `KmsAdmin` over the SCC) but never
`nv-stx-kms-core` (SEAM-01 §3.3 layering bans); nv-stxctl reaches KMS administration only through SEAM-17 management
routes with the generated client and links neither `nv-stx-kms-proto` nor `nv-stx-kms-core` [ARCH] generated
management client only (ADMIN §3 L95; SEAM-01 §2, §3.6). Cryptography uses
`aws-lc-rs` and `rustls` with the `aws-lc-rs` provider by default [ARCH] (MVP §10 L720; §22 L1646); the optional
RustCrypto provider stays off by default (§3.17). Native code is limited to narrow NVIDIA/HSM adapters where required
[ARCH] (MVP §4 L290). The consensus/state library is a maintained implementation selected at M0 [ARCH] (MVP §10 L676)
and is confined to `nv-stx-kms-core` [PROPOSED] (SEAM-01 §3.14).

[PROPOSED] Enforcement points carry `// SEAM-22 INV-KMS-NN: <reason>`, for example in `policy.rs`
(`decide_lease`), `state/machine.rs` (apply-time checks), `seal/ceremony.rs`, `destroy.rs`, `session.rs` and
`cp-022-kms-adapters/src/pkcs11.rs`. `nv-stx-kms-core` exposes `SEAM_VERSION = "0.1"`; `nv-stx-kms-proto::admin`
exposes `ADMIN_SEAM_VERSION = "0.1"`. `services/nv-stx-kms/Cargo.toml` and `providers/cp-022-kms-adapters/Cargo.toml`
declare `seams-consumed = ["SEAM-22", "SEAM-15", "SEAM-12", "SEAM-13", "SEAM-19", "SEAM-20"]` (the service) and
`["SEAM-22", "SEAM-16", "SEAM-20"]` (CP-022); consumers listed in the header declare `"SEAM-22"` in `seams-consumed`.

### 3.2 Activation and deployment profiles

[ARCH] A deployment whose selected features need no data-key service omits the KMS (MVP §3 L218; MKT L86). When
a selected feature requires KMS, production placement is dedicated by default (MVP §3 L218). The dedicated
enterprise profile runs only KMS, its state store and required platform/management services on qualified BF3/BF4
cards, normally three members (MVP §3 L228) (`bluefield` profile; `generic-host`: §3.25). Single-DPU development adds a separate `nv-stx-kms` process with
independent local key state and an explicitly configured single-member group (MVP §3 L230). Colocating the KMS on a
production storage/LB card is a separate, explicitly weaker profile (MVP §10 L682).

| Deployment | Members | Custody `ProfileRef` (SEAM-02 §3.12) | Transport | Status |
|---|---|---|---|---|
| No key consumer | 0 | — | — | No unit installed [ARCH] (MVP §18 L1342); the unused data-KMS is never reported unhealthy [ARCH] (MVP §15 L1027); status value `not_used` [PROPOSED] |
| Dedicated enterprise KMS | 3 (one-member loss), 5 (two losses) | `kms-custody-dedicated-dpu` v1 | `hybrid-kms` (M1), `pqc-authenticated-kms` (M2) | Production [ARCH] (MVP §10 L671, L676) (`bluefield` profile; `generic-host`: §3.25) |
| Dedicated + external HSM | 3 or 5 | `kms-custody-external-hsm` v1 | as above, plus a documented KMS-to-HSM hop | Optional; advertised only after its own qualification [ARCH] (MVP §10 L672; §21 L1572) |
| Dedicated + TPM-assisted bootstrap | 3 or 5 | `kms-custody-tpm-bootstrap` v1 (modifier of dedicated) | as above | Optional after qualification [ARCH] (MVP §10 L673) |
| Colocated development | 1 (single-member group) | `kms-custody-colocated-dev` v1 | `kms.local` UDS plus loopback `kms.client` for PQ interop | Development only; never a production label [ARCH] (MVP §10 L674; §3 L230, L236) |
| Colocated production (weaker) | — | `kms-custody-colocated-production` v1, reserved and rejected (`ProfileNotImplemented`) by the SEAM-02 §3.12 registry row | — | Explicitly weaker, not covered by the dedicated enterprise profile [ARCH] (MVP §10 L682); not offered in M1 (OD-KMS-17 closed, operator decision, 31 October 2026 (D16), which also closes SEAM-19 OD-DEP-28); any later offer is decided at M3 with separate qualification and labels, never reported as the dedicated profile |

[ARCH] One shared consensus group holds all admitted namespace key domains by default; no per-namespace card,
process, volume or quorum (MVP §10 L667, L676). [PROPOSED] M1-M3 run exactly one group per authority; a later
multi-group split for scale is reserved, and no group is ever bound to one namespace (OD-KMS-21).

### 3.3 Trust boundary, card admission and administrative roles

**Boundary** [ARCH] (MVP §10 L665):

| Inside the KMS trust boundary | Outside it |
|---|---|
| The dedicated card's Arm processors, RAM, boot media, crypto devices, firmware, kernel | nv-stx-storage and nv-stx-lb processes |
| `nv-stx-kms` processes and private state (state store, unseal manifest, TPM bundle) | Client workloads, tenants, S3 clients |
| Authorized KMS administrators and officers | The hosting server OS (x86 host) |
| BMC/firmware-management authority | Ordinary storage administrators |
| CP-022 adapters linked into nv-stx-kms [ARCH] (MVP §4 L290) | TiKV/PD, console, HAProxy |

[ARCH] Compromise of the trusted KMS OS/firmware can expose software-held keys; this is a declared property of the
default profile (MVP §10 L665). A card whose host can still read its memory or replace its firmware does not
establish the boundary; host power/reset denial of service is a modeled availability risk (MVP §10 L665). Excluding
the KMS OS/administrator requires the confidential layer (MVP §10 L667; CONF §5.4 L216-L227). Key custody requires
qualified NVIDIA device admission, approved signed software, authenticated service identities and authorized key
release within this trusted-administrator boundary; no FIPS 140 certification, certified HSM or confidential computing
is required (MVP §1 L26). The baseline trusts the approved DPU OS, firmware and security administrators (MVP §3 L260).

**Card admission preflight.** [ARCH] Before admitting a KMS card, configure the exact supported restricted/host-
isolation mode, IOMMU/DMA restrictions, management-network separation, signed boot/update policy and controlled
debug/RShim/BMC access (MVP §10 L665). [PROPOSED] The agent evaluates a hardening record (format SEAM-19, claim
classes SEAM-13) and the KMS refuses `InitAuthority`, `AddMember` and unseal on a card whose record fails. (0.13)
The custody half of that decision is `authority::admit_member` (§3.25.1 item 1), shared with generic hosts:

```rust
// crates/nv-stx-kms-core/src/authority.rs (consumed from SEAM-19's record type)
pub struct KmsCardHardening {
    pub node_id: NodeId,
    pub host_isolation: MemberClaim<HostIsolationMode>,      // exact mode name and values: qualify in M0 per SKU/BSP
    pub iommu_dma_restricted: MemberClaim<bool>,
    pub management_separated: MemberClaim<bool>,             // Management interface != Control/KmsPeer (SEAM-12 OD-NET-10)
    pub signed_boot_update: MemberClaim<SignedBootPolicyRef>,
    pub debug_controls: MemberClaim<DebugControls>,          // RShim, BMC console, debugger access; fields qualified in M0 per SKU/BSP
    pub kms_only_roles: MemberClaim<bool>,                   // only KMS, its store, required platform/management services
    pub state_device: MemberClaim<StateDeviceRef>,           // independent DPU-local storage (MVP §10 L678)
    pub tpm: Option<MemberClaim<TpmRef>>,                    // only for kms-custody-tpm-bootstrap
    pub record_digest: [u8; 32],                             // SHA-256 of the canonical record; stored in MemberRecord
}
// Named MemberClaim so it does not collide with SEAM-13's `Claim` (registry claim) or SEAM-11's `Claimed<T>` (inventory).
pub struct MemberClaim<T> {
    pub value: T, pub class: ClaimClass, pub evidence: Option<EvidenceRef>,
    pub observed_at: (UnixMillis, TimeQuality),              // SEAM-06; informational, never a safety input
}
// ClaimClass: nv_stx_types::ClaimClass (semantics SEAM-13; [ARCH] three claim types, MVP §3 L262)
```

[ARCH] Vendor details of these modes are not invented here; they are qualified in M0 against the exact SKU, BSP
and firmware (MVP §10 L686, L692; §23 L1682). On fsp01 (B3220, firmware 32.50.1002, BFB `bf-bundle-3.5.0-89_26.07_ubuntu-24.04_prod`, DOCA 3.5.0098 since
1 November 2026, operator decision D26)
UEFI Secure Boot is enabled and the card is in DPU mode (`INTERNAL_CPU_MODEL=EMBEDDED_CPU`), but it **cannot**
establish the dedicated KMS boundary: its restricted/host-isolation, IOMMU/DMA and RShim/BMC settings have not been
probed and may not be changed without the operator's go (no firmware or BFB change); it sits in a shared lab host;
and it runs resident non-KMS software (kubelet with doca-telemetry-service, OVS, DMS, XLIO/VMA) and would also host
lb/storage, so "running only KMS, its state store and required platform/management services" (MVP §3 L228) fails.
It can only *exercise* the colocated development profile, labelled single-card development evidence. Its data disk
`/mnt/kingston1tb` is the host's NVMe exported over NVMe-oF, which fails MVP §1 constraint 3 (MVP §1 L48); KMS state is
never placed on it, because it is not independent DPU-local storage (MVP §10 L678) [PROPOSED rule].

**Administrative roles** [ARCH separation (MVP §10 L667; §18 L1321; ADMIN §4 L150)]; role names are SEAM-14's, the
two marked are [PROPOSED] additions (OD-KMS-15):

| Role | Scope | May | Approval rules |
|---|---|---|---|
| `system.security-admin` | System | Approve authority genesis, member admission, officer-set changes, transport-profile admission | Independent of the requester [ARCH] (MVP §3 L274) |
| `system.super-admin` | System | Admit custody adapters [ARCH] (ADMIN §4 L150) | Cannot read keys or bypass retention [ARCH] (ADMIN §2 L87) |
| `system.kms-admin` [PROPOSED] | System | Fleet operations: member add/remove request, leadership transfer, backups, SEK rotation, status | Never combined with storage/platform admin roles in presets |
| `node.kms-officer` [PROPOSED] | Node: bound on each KMS card and evaluated at that card's node authority (SEAM-14 §3.9 node-scope form; named `system.kms-officer` before 31 Oct 2026) | Receive and submit recovery shares, run recovery tests | Officers are listed in the unseal manifest; k distinct officers needed [ARCH] approval quorum (MVP §10 L678) |
| `namespace.key-admin` | Namespace | Key policies and key actions (generate, rotate, revoke, retire, reinstate, destroy request, recover) | Never combined with `namespace.admin` in presets (SEAM-14); destructive actions need approvals (§3.19) |
| Storage/platform administrators | — | Nothing on the KMS | [ARCH] separate from key administrators (MVP §18 L1321) |

### 3.4 Identifiers

[PROPOSED] ID kinds in the KMS range `0x0070-0x007F` (SEAM-15 uses `0x0060-0x006F`). SEAM-02 §3.2 records these
rows (OD-DM-20), so OD-KMS-18 is closed. All are 16-byte random, non-zero, never reused (SEAM-02 §3.2 rules).

| Code | Prefix | Rust type | Entity | Issued by |
|---|---|---|---|---|
| 0x0070 | `km` | `KmsMemberId` | One member (one card) of an authority | nv-stx-kms at `AddMember`/genesis |
| 0x0071 | `kv` | `CustodyProviderId` | One admitted custody-provider instance | nv-stx-kms at `AdmitCustodyProvider` |
| 0x0072 | `ko` | `OfficerId` | One enrolled recovery officer | nv-stx-kms at genesis/officer-set change |
| 0x0073 | `kb` | `KmsBackupId` | One KMS backup bundle | nv-stx-kms |
| 0x0074 | `kx` | `KmsApprovalId` | One approval request | nv-stx-kms |
| 0x0075 | `kc` | `CeremonyId` | One unseal, share-delivery or recovery-test ceremony | nv-stx-kms (in memory only) |
| 0x0076 | `kz` | `RewrapCampaignId` | One rewrap campaign after rotation | nv-stx-kms |
| 0x0077-0x007F | — | — | Reserved for KMS | — |

Reused from SEAM-15: `KeyId` (0x0060), `LeaseId` (0x0061), `KeyAuthorityId` (0x0062), `KeyRequestId` (0x0063),
`KeyHierarchyId` (0x0064), `KeyVersion` (u64 ≥ 1), `KeyRef v1`, `AuthorityStamp`, `KmsClientRole` (§3.4 there).
Reused from SEAM-02: `KeyPolicyGeneration` (SEAM-02 §3.8 generation type, one per (namespace, security domain,
purpose); u64 on the wire), distinct from SEAM-02's namespace authorization `PolicyGeneration`. Time values use
SEAM-06 types: `UnixMillis` with `TimeQuality` for recorded instants, `QualifiedNow` where an uncertainty interval
is needed; none of them ever extends a lease (SEAM-06 §3.15). `RecoveryGeneration` is a SEAM-02 §3.8 generation
(`NonZeroU64` newtype: first value 1, checked `next()`, never 0), incremented on every officer-set or recovery-root
change. KMS-private scalars of `nv-stx-kms-core` [PROPOSED], which SEAM-02 §3.8 records as not DM generations and
which cross no seam: `AuthorityEpoch` (u32, starts at 1, incremented only by authority restore §3.21),
`SekGeneration` (u32, starts at 1, so 0 is never a valid value), `RevocationSeq` (u64, authority-wide), `AuditIndex`
(u64, K1 stream). One that later crosses a seam becomes a SEAM-02 §3.8 row first.

### 3.5 Key classes and the namespace hierarchy

[ARCH] Serve many namespaces from one fleet with independent namespace key roots, scoped identities/handles,
key-cache entries, audit records and recovery material; there is no tenant-wide or cluster-wide root that unwraps
every namespace (MVP §10 L667). Persistent roots are encrypted under independent namespace seal/recovery keys with
protected operator-held recovery material or another explicitly independent unseal authority (MVP §10 L678).
Roots stay inside the custody boundary and are never leased to lb/storage; HSM roots stay in the HSM (MVP §10
L643). The KMS contract covers object, metadata, fingerprint, audit and backup hierarchies (MVP §10 L708).

```mermaid
flowchart TB
    subgraph OFF[Officers - offline, k of n]
        S1[share 1] --- S2[share 2] --- SN[share n]
    end
    subgraph AUTH[Authority level - unseal authority and media protection, never wraps a KEK]
        ARR[ARR authority recovery root, memory only]
        SEK[SEK state encryption key]
        AUSK[AuSK authority signing key]
    end
    subgraph NS[One namespace - independent of every other namespace]
        NSK[NSK namespace seal key]
        NRK[NRK namespace root - never leaves custody]
        NRSK[NRSK namespace record signing key]
        KEK[KEK per domain and purpose, versioned - never leaves]
        WK[Working key per domain and purpose, versioned: IWK, MAC, fingerprint, seal, backup IWK]
    end
    OFF -->|reconstruct| ARR
    ARR -->|escrow wrap| SEK
    ARR -->|escrow wrap, per-namespace context| NSK
    SEK -->|encrypts store values and log entries| STORE[(state store)]
    SEK -->|seals| AUSK
    NSK -->|seals| NRK
    NSK -->|seals| NRSK
    NRK -->|wraps| KEK
    KEK -->|wraps| WK
    WK -->|leased under policy, SEAM-15 mode 1| CLIENT[nv-stx-storage worker]
    KEK -->|wraps pool DEKs, SEAM-15 mode 2| CLIENT
```

| Class | Scope | Size / algorithm | Generated | Persisted as | Leaves the KMS? | Tag |
|---|---|---|---|---|---|---|
| ARR authority recovery root | Authority, per `RecoveryGeneration` | 32 B | `SystemRandom` at genesis or officer-set change | Never persisted; only officer shares (§3.14) and, in the TPM profile, a TPM-sealed bundle | Never; reconstructed only from k shares or received by peer unseal | [PROPOSED] form of the "independent unseal authority" [ARCH] (MVP §10 L678); its escrow of every namespace's NSK, against "no tenant-wide or cluster-wide root that unwraps every namespace" (MVP §10 L667), is settled by OD-KMS-03 (closed, operator decision, 31 October 2026 (D14); an interpretation, MVP text unchanged) on three terms: it only restores the KMS itself, never decrypts customer data and needs k-of-n officers to use (INV-KMS-41) |
| SEK state encryption key | Authority, per `SekGeneration` | 32 B | random | Escrowed under ARR in the unseal manifest and state | Never (peer unseal only) | [PROPOSED]; media protection analogous to [ARCH] (MVP §6 L389) and shared encrypted journals/snapshots (MVP §10 L667) |
| AuSK authority signing key | Authority | ECDSA P-384 (M1); plus ML-DSA-65 (M2) | random | Private part sealed under SEK | Public part only | [PROPOSED]; ML-DSA-65 [ARCH] (MVP §10 L715) |
| NSK namespace seal key | Namespace, per `RecoveryGeneration` | 32 B | random, independent per namespace | Escrowed under ARR with the namespace context (family 0x15) | Never | [ARCH] independent namespace seal/recovery keys (MVP §10 L678) |
| NRK namespace root key | Namespace | 32 B (software) or HSM object | random / inside HSM [ARCH] (MVP §10 L736) | Sealed under NSK (software); HSM handle reference (HSM) | Never [ARCH] (MVP §10 L643) | [ARCH] independent namespace roots (MVP §10 L667) |
| NRSK namespace record signing key | Namespace | ECDSA P-384 (M1); plus ML-DSA-65 (M2) | random | Private part sealed under NSK | Public part only | [ARCH] namespace-authorized trust keys (MVP §10 L715); ECDSA P-384 [PROPOSED] (OD-KEY-08) |
| KEK | (namespace, security domain, purpose), versioned lineage | 32 B AES-256 | random, never derived [ARCH] (MVP §10 L637, L713) | Wrapped under NRK (software) or HSM object | Never | [ARCH] namespace KEKs (MVP §10 L641, L713) |
| Working key | (namespace, domain, purpose), versioned lineage | IWK 32 B; MAC 48 B; fingerprint 32 B; seal 32 B (sizes SEAM-15 §3.4) | random | Wrapped under the purpose KEK | Only as a bounded lease when policy permits export [ARCH] (MVP §10 L641, L736) | [ARCH] |
| Pool DEK | One record | 32 B | random by the KMS in `prewrapped-pool` mode | Not retained; returned plain + wrapped once (`IssueDekBatch`) | Yes, single use, to the authorized worker | [ARCH] (MVP §10 L641) |
| LBK local bootstrap key | One member | 32 B | random | Sealed by the TPM | Never | [ARCH] TPM-assisted bootstrap (MVP §10 L673) |

[ARCH] Identical content in two namespaces is separately encrypted with independent key material (MVP §6 L417;
§18 L1297); keys are never derived from content fingerprints (MVP §10 L637). [PROPOSED] Every namespace-level key
is generated independently with `aws_lc_rs::rand::SystemRandom` (OS-backed [ARCH] (MVP §10 L724)); no namespace key
is derived from ARR, SEK or another namespace's key. ARR and SEK never wrap an NRK, KEK or working key: an attacker
holding the state store and SEK still needs the namespace's NSK, which exists only in memory of unsealed members,
in ARR-wrapped escrow and (TPM profile only) in the TPM-sealed bundle. **Honesty note:** ARR plus the escrow records
can recover every namespace's NSK, so k officers acting together can restore every namespace's key state into an
unsealed KMS. The draft reads MVP §10 L678 ("operator-held recovery material or another explicitly independent unseal
authority") as permitting this and L667 as forbidding an *operational* cross-namespace root. That reading is settled
by OD-KMS-03 (closed, D14): the architecture owner accepted ARR as the unseal authority (operator decision, 31 October
2026 (D14); an interpretation, the MVP text is unchanged) on three terms, which INV-KMS-41 states and CT-KMS-43 tests:

1. ARR can only restore the KMS itself: it wraps the escrow at genesis and at an officer-set change and the section
   keys of a KMS backup bundle, and opens them only for unseal (§3.14), the recovery test, bundle restore and
   namespace section import (§3.21).
2. ARR can never decrypt customer data: it never wraps or unwraps an NRK, NRSK, KEK, working key or pool DEK, and no
   ARR operation releases ARR, an NSK or any key below it outside the memory of unsealed admitted members; keys reach
   clients only through the lease decisions of §3.10.
3. ARR needs several officers to use: after a full seal it returns only by reconstruction from k distinct enrolled
   officer shares (production `k ≥ 2`, `n ≥ 3`; `k = n = 1` only in the colocated development profile).

The ARR design (§3.5, §3.14, §3.21) therefore stands, and option (c) of OD-KMS-03 is not selected. One point stays
with the operator [PROPOSED]: the optional U3 TPM-assisted path (§3.14) opens a member-held ARR copy at restart
without officers, so it is checked against term 3 before `kms-custody-tpm-bootstrap` is offered (M2, if selected).

Member TLS keys are not KMS keys. Each KMS member holds `kms`-plane certificates issued by the verifier for
`kms.peer` (SEAM-13 §3), and also an `svc` leaf with role `kms` used only as a `verifier.api` client (SEAM-12
listener 0x0040 and egress E-19: `WatchRevocations`, `GetRevocationSnapshot`, `GetTrustBundle`, `GetStatus`,
`ReportPeerEvidence`) and, from 0.8, to sign the K1 audit batches (SEAM-13 §3.19.2 `audit-seal`, §3.23 Sealer row)
[PROPOSED] (SEAM-13 §3.20); signing is not authentication on a plane, and the `svc` leaf is never presented on
`kms.client` or `kms.peer`, and, for TLS, `svc` CAs are trusted only for `kms.client` callers (§3.16); the same `svc`
CAs also anchor the signer chains of `KmsAdminAssertion`s, which the KMS checks without presenting a leaf of its own
(§3.19; SEAM-13 §3.19.1). The KMS issues no
identity [ARCH] (MVP §10 L663; SEAM-13 INV-ID-27).

### 3.6 Internal wrap, seal and store constructions

[ARCH] Envelopes authenticate namespace, purpose, key/version and suite with an established authenticated wrapping
construction; no invented hybrid combiner; no raw KEM secrets in an application envelope; KEM-based wrapping needs a
separately reviewed specification (MVP §10 L713, L718). [PROPOSED] KMS-internal constructions reuse the SEAM-15
`aes256-kwp-ctx-v1` family so one reviewed implementation serves both seams (OD-KEY-02); contexts use a distinct
prefix `"NXK1"` so no KMS-internal context can collide with a SEAM-02 `"NXA1"` AAD.

| Construction | Definition | Used for |
|---|---|---|
| `kms-kwp-ctx-v1` | `k' = HKDF-SHA-384(salt = "NVSTX-KMS-WRAP-v1", ikm = wrapping key, info = context bytes, L = 32)`; output `AES-256-KWP(k', key)` (NIST SP 800-38F, with padding) | ARR→SEK, ARR→NSK escrow, NSK→NRK/NRSK seals, SEK→AuSK seal (§3.12 family `0x01`; corrected as built, #1469), NRK→KEK, KEK→working key, LBK→bootstrap bundle |
| SEAM-15 `aes256-kwp-ctx-v1` with `WrapContext v1` | exactly as SEAM-15 §3.7.2-§3.7.3 | KEK→pool DEK (mode 2), so clients persist a standard WRAPPED_DEK |
| `kms-store-gcm-v1` | per value: `salt[16]` random; `k = HKDF-SHA-384(SEK_gen, salt, info = StoreValueContext, 32)`; `nonce[12]` random; AES-256-GCM with AAD = StoreValueContext; bytes `0x01 ‖ sek_gen u32 ‖ salt ‖ nonce ‖ ct ‖ tag[16]` (overhead 49 B) | State values, encrypted log-entry payloads, snapshot chunks |
| `shamir-gf256-v1` | Shamir secret sharing over GF(2^8), byte-wise, secret 32 B, share = `x u8 ‖ y[32]`, `x ∈ 1..=n`, `2 ≤ k ≤ n ≤ 16` and `n ≥ 3` in production; `k = n = 1` only in development | ARR shares (§3.14) |
| Commitments | `HMAC-SHA-256(secret, "nvstx-kms-commit-v1" ‖ context)` | Detect a wrong reconstruction without revealing the secret |

The exact `aws-lc-rs` APIs for KWP, HKDF, AES-GCM, ECDSA P-384 and ML-DSA-65 on the pinned release are qualified in
M0 [PROPOSED]; the algorithm choice never depends on DOCA [ARCH] (MVP §10 L696). Shamir uses a reviewed
implementation selected at M0 with conformance vectors and a constant-time review (OD-KMS-04) [PROPOSED; ARCH
review requirement for unaudited crates (MVP §10 L724)].

**`NXK1` contexts** (`schemas/records/kms/contexts.v1.md`), big-endian, all IDs 16 B [PROPOSED]:

| Kind | Name | Layout | Bytes |
|---|---|---|---|
| 0x0101 | EscrowContext | `"NXK1"` ‖ kind ‖ authority_id ‖ authority_epoch u32 ‖ secret_kind u16 (1 SEK, 2 NSK, 3 canary) ‖ tenant_id ‖ namespace_id (zero for SEK/canary) ‖ recovery_generation u64 ‖ secret_generation u64 (the `SekGeneration`, zero-extended, when secret_kind = 1; for secret_kind 2 and 3 the field is absent, encoded as eight zero bytes; presence is fixed by secret_kind, and 0 is never a `SekGeneration`) | 76 |
| 0x0102 | ArrCommitContext (0.9) | `"NXK1"` ‖ kind ‖ authority_id ‖ authority_epoch u32 ‖ recovery_generation u64: the context of the unseal manifest's `arr_commitment` = `HMAC-SHA-256(ARR, "nvstx-kms-commit-v1" ‖ ArrCommitContext)` (the "Commitments" construction above) | 34 |
| 0x0201 | SealContext | `"NXK1"` ‖ kind ‖ authority_id ‖ tenant_id ‖ namespace_id ‖ hierarchy_id ‖ key_class u16 ‖ key_id ‖ key_version u64 ‖ recovery_generation u64 | 104 |
| 0x0301 | KekWrapContext | `"NXK1"` ‖ kind ‖ authority_id ‖ tenant_id ‖ namespace_id ‖ security_domain_id (zero for namespace-wide purposes) ‖ purpose u16 ‖ kek_key_id ‖ kek_version u64 ‖ nrk_version u64 | 104 |
| 0x0302 | WorkingKeyWrapContext | `"NXK1"` ‖ kind ‖ authority_id ‖ tenant_id ‖ namespace_id ‖ security_domain_id ‖ purpose u16 ‖ working_key_id ‖ working_version u64 ‖ kek_key_id ‖ kek_version u64 | 120 |
| 0x0401 | StoreValueContext | `"NXK1"` ‖ kind ‖ authority_id ‖ family u8 ‖ reserved u8 ‖ storage_key_sha256[32] ‖ record_struct_code u16 ‖ record_schema_version u16 | 60 |
| 0x0501 | BackupSectionContext | `"NXK1"` ‖ kind ‖ authority_id ‖ backup_id ‖ section_kind u16 ‖ tenant_id ‖ namespace_id ‖ recovery_generation u64 | 80 |
| 0x0601 | SealedBundleContext (named TpmBundleContext before 0.14; bytes unchanged) | `"NXK1"` ‖ kind ‖ authority_id ‖ member_id ‖ node_id ‖ recovery_generation u64 ‖ sek_generation u32 | 66 |

Changing a single context byte makes unwrap fail; CT-KMS-05 flips every field.

**OD-KMS-25 (closed (a), 1 November 2026):** the field lists are the contract and the Bytes column above is corrected to
60, 80 and 66 (it had read 62, 92 and 74 since the first draft; the other four rows always agreed). StoreValueContext's
`reserved` byte is zero and a non-zero value is rejected. If the M0 crypto review (OD-KMS-04, OD-KMS-12) wants an
`authority_epoch` binding (one reading of the former 92/74 figures, recorded only as a hypothesis), it becomes new
context kinds `0x0502` and `0x0602` (kinds are append-only), never a reinterpretation of `0x0501` or `0x0601`
[PROPOSED]. **Open (OD-KMS-26):** the `shamir-gf256-v1` row does not fix the field polynomial, the share x encoding or
the coefficient order; the M0 implementation follows OD-KMS-26's recommended default [PROPOSED].

### 3.7 Key lineages, versions and their state machine

[ARCH] Key-version changes are committed through quorum before acknowledgment (MVP §10 L676). Old key versions stay
independently recoverable while objects, WORM versions or backups depend on them (MVP §10 L680; §18 L1319). Same-
provider rotation may rewrap DEKs without rewriting object data (MVP §10 L643). Root deletion or software rollback
cannot bypass retention (MVP §10 L742). [PROPOSED] Record shapes, struct codes, states and transitions below:

```rust
// crates/nv-stx-kms-core/src/lineage.rs
pub enum KeyClass { Kek = 1, WorkingKey = 2, NamespaceRoot = 3, NamespaceSeal = 4, RecordSigning = 5 }
// SealContext key_class 6 is reserved for the SEK→AuSK seal (#1469, `state::ausk::AUSK_SEAL_KEY_CLASS`). It stays out
// of this enum because an AuSK is never a lineage.
pub struct KeyLineageRecord {                    // struct code 0x2213 (family 0x13)
    pub key_id: KeyId, pub domain: KeyDomain,    // SEAM-15 KeyDomain {scope, security_domain, purpose}
    pub class: KeyClass,
    pub parent: Option<KeyId>,                   // KEK lineage for a working key; None for KEKs (parent is NRK)
    pub provider: CustodyProviderId,
    pub current_active: Option<KeyVersion>,      // at most one Active version per lineage
    pub next_version: KeyVersion,
    pub rotation: Option<RotationSchedule>,      // optional automatic rotation period
    pub created: AuditIndex,
}
#[repr(u8)]
pub enum KeyVersionState { Active = 1, DecryptOnly = 2, Retired = 3, Revoked = 4, DestroyPending = 5, Destroyed = 6 }
pub struct KeyVersionRecord {                    // struct code 0x2214 (family 0x14)
    pub key: KeyRef,                             // SEAM-15 KeyRef v1
    pub state: KeyVersionState,
    pub state_generation: u64,                   // +1 on every transition; never decreases
    pub material: KeyMaterialRef,
    pub wrap_alg: u16,                           // kms-kwp-ctx-v1 = 0x0101 (KMS-internal registry)
    pub wrapped_under: Option<KeyRef>,           // KEK version for a working key; NRK version for a KEK
    pub created_stamp: AuthorityStamp, pub state_stamp: AuthorityStamp,
    pub export_permitted: bool,                  // may be leased as a working key (mode 1)
    pub backup_coverage: Option<KmsBackupId>,    // first completed KMS backup containing this version (§3.21)
    pub destroy: Option<DestroyIntent>,          // §3.20
}
pub enum KeyMaterialRef {
    Software { blob: Vec<u8> },                                   // kms-kwp-ctx-v1 output
    Provider { provider: CustodyProviderId, handle: ProviderHandleRef }, // never key bytes (HSM profile)
    Destroyed { commitment: [u8; 32] },                           // tombstone after destruction
}
```

```mermaid
stateDiagram-v2
    [*] --> Active: GenerateKey or RotateKey (quorum commit)
    Active --> DecryptOnly: RotateKey (new version becomes Active)
    Active --> Revoked: RevokeKey (security)
    DecryptOnly --> Revoked: RevokeKey
    DecryptOnly --> Retired: RetireKey (needs rewrap campaign complete or explicit approval)
    Retired --> DecryptOnly: RecoverKey (approval; e.g. restoring a backup)
    Revoked --> DecryptOnly: ReinstateKey (dual approval, new revocation_seq, never a rollback)
    Retired --> DestroyPending: RequestKeyDestruction (clearance + approvals + no backup dependency)
    Revoked --> DestroyPending: RequestKeyDestruction (same guards)
    DestroyPending --> Retired: CancelKeyDestruction (within cooling period, from Retired)
    DestroyPending --> Revoked: CancelKeyDestruction (within cooling period, from Revoked)
    DestroyPending --> Destroyed: cooling period elapsed, guards re-checked at apply
    Destroyed --> [*]
```

Operations permitted per state [PROPOSED; Revoked semantics follow ARCH "revocation stops new grants" (MVP §3 L278)]:

| State | Lease with `WRAP`/`SEAL`/`MAC`/`FINGERPRINT` | Lease with `UNWRAP`/`OPEN`/`MAC_VERIFY` | `IssueDekBatch` | `UnwrapDeks` | Rewrap source | Rewrap target | In KMS backups |
|---|---|---|---|---|---|---|---|
| Active | yes | yes | yes | yes | — | yes | yes |
| DecryptOnly | no | yes | no | yes | yes | no | yes |
| Retired | no | no | no | no | no | no | yes |
| Revoked | no | no | no | no | no | no | yes |
| DestroyPending | no | no | no | no | no | no | yes |
| Destroyed | no | no | no | no | no | no | tombstone only |

| Transition | Initiator role | Approvals (default) | Quorum commit | Notice to clients | Audit kind |
|---|---|---|---|---|---|
| Generate / Rotate | `namespace.key-admin` or rotation schedule | none | yes | `RotationAvailable` (SEAM-15 §3.14) | `kms.key.created`, `kms.key.rotated` |
| Revoke | `namespace.key-admin`, `system.kms-admin` | none (revocation is never delayed) | yes, then `RevocationSeq + 1` | `RevocationNotice` | `kms.key.revoked` |
| Retire | `namespace.key-admin` | 1 other key admin if the rewrap campaign is not complete | yes | `PolicyChanged` | `kms.key.retired` |
| Recover (Retired→DecryptOnly) | `namespace.key-admin` | 1 other key admin | yes | `PolicyChanged` | `kms.key.recovered` |
| Reinstate (Revoked→DecryptOnly) | `namespace.key-admin` | 2 other key admins + `system.security-admin` | yes, new `RevocationSeq` | `PolicyChanged` | `kms.key.reinstated` |
| Destroy request / cancel / complete | `namespace.key-admin` | 2 other key admins (§3.20) | yes (intent, cancel, completion) | none | `kms.key.destroy_intent`, `kms.key.destroy_cancelled`, `kms.key.destroyed` |

[ARCH] Changing the encryption provider or algorithm is a new bucket and copy, never an in-place re-encryption; the
KMS implements only same-profile rewrapping (MVP §10 L643, L657, L742; MKT L485). [PROPOSED] A lineage never
changes provider, purpose, domain or wrap construction; a different provider is a different lineage in a new
security domain.

### 3.8 Authority record and namespace key domains

[PROPOSED] Record shapes and struct codes:

```rust
// crates/nv-stx-kms-core/src/authority.rs
pub struct AuthorityRecord {                              // struct 0x2201, family 0x01
    pub authority_id: KeyAuthorityId, pub epoch: AuthorityEpoch,
    pub trust_domain: TrustDomain,                        // prod | dev-<id> (SEAM-13)
    pub custody: ProfileRef,                              // §3.2
    pub admitted_transport: BTreeSet<ProfileRef>,         // hybrid-kms, pqc-authenticated-kms, legacy-classical-only
    pub officers: OfficerPolicy,                          // n, k, recovery_generation
    pub sek_generation: SekGeneration,
    pub min_software: ReleaseFloor,                       // refuse unseal on an older signed release (§3.14 encoding)
    pub defaults: AuthorityPolicy,                        // §3.9 defaults, limits
    pub backup: KmsBackupPolicy,                          // §3.21
    pub ausk_public: Vec<PublicKeyInfo>,                  // pinned trust anchors for clients (SEAM-15 descriptor)
    pub genesis_approval: KmsApprovalId,
}
// crates/nv-stx-kms-core/src/domain.rs
pub struct NamespaceKeyDomainRecord {                     // struct 0x2210, family 0x10
    pub scope: NamespaceScope,                            // tenant + namespace
    pub hierarchy_id: KeyHierarchyId,                     // SEAM-03 encryption_hierarchy_ref
    pub state: DomainState,
    pub custody: ProfileRef, pub required_transport: ProfileRef,   // from NamespaceSecurityProfile.key_profiles (SEAM-02)
    pub revocation_class: RevocationClass,                // standard | strict (SEAM-15 §3.11.3)
    pub recovery_generation: RecoveryGeneration,
    pub nrk: KeyRef, pub nrsk: KeyRef,
    pub security_domains: BTreeSet<SecurityDomainId>,
    pub provider: CustodyProviderId,
    pub restore: Option<(RestoreId, RestorePhase)>,       // SEAM-24 restore; Some only while Restoring (table below)
    pub created: AuditIndex, pub state_stamp: AuthorityStamp,
}
#[repr(u8)] pub enum DomainState { Active = 1, Suspended = 2, Deleting = 3, Restoring = 4, Tombstoned = 5 }
#[repr(u8)] pub enum RestorePhase { Staging = 1, Promoting = 2 }
```

| Transition | Trigger | KMS behaviour | Tag |
|---|---|---|---|
| (none) → Active | `EnsureKeyDomain` from CP-023 when the namespace first selects a key-using feature, idempotent by request ID | Generate NSK, NRK, NRSK; escrow NSK under ARR; commit; publish `NamespaceTrustKeyRecord` | [ARCH] KMS used only when a selected feature needs it (MVP §10 L617); lazy activation measured (CONF §5.4 L225); [PROPOSED] trigger |
| Active → Suspended | namespace suspension (SEAM-17/CP-023) | Deny new leases (`NAMESPACE_INACTIVE`); revoke active leases of the namespace (reason `namespace_suspended`); keep every key version | [ARCH] suspension denies new access and fences capabilities (MVP §6 L464) |
| Suspended → Active | resume | Leases may be acquired again | [ARCH] (MVP §6 L464) |
| Active/Suspended → Deleting | namespace deletion | No new leases; schedule destruction of versions only as clearances arrive | [ARCH] key versions block destructive teardown until protection ends (MVP §6 L464) |
| (none) → Restoring (`Staging`) | R4 namespace section import for DR or a replacement authority (§3.21), carrying the SEAM-24 `restore_id` | Only restore-scoped staging leases, and only after nv-stx-verifier admission of the target nv-stx-storage identity (SEAM-24 V6): `backup-wrap` `UNWRAP` (role `BackupWorker`) and `metadata-value` `OPEN` (role `Storage`), both held inside nv-stx-storage, bound to the domain's `restore_id` and revoked when promotion begins or the restore is aborted; every data-path grant (`WRAP`, `SEAL`, `MAC`, `FINGERPRINT`, `IssueDekBatch`, other purposes) stays refused | [PROPOSED] following [ARCH] restore into a fenced staging domain, recover required keys, then publish after checksum/ACL verification (MVP §14 L1011); consumer SEAM-24 §3.14.3 |
| Active/Suspended or Restoring (`Staging`) → Restoring (`Promoting`) → Active/Suspended | SEAM-24 restore or DR promotion begins and completes (`SetKeyDomainState`; SEAM-02 §3.15) | No leases while `Promoting`; on completion the domain returns to `Active` or `Suspended` to match the namespace and `restore` is cleared | [PROPOSED] (SEAM-02 §3.15; SEAM-24 §3.14.4) |
| Deleting → Tombstoned | last version and roots destroyed | IDs never reused; escrow deleted; tombstone kept | [ARCH] retired IDs stay tombstoned (MVP §6 L464) |

Billing or license state never moves a domain: [ARCH] billing suspension never revokes decryption keys merely for
license expiry; license expiry cannot revoke object encryption keys (ADMIN §7 L239; MKT L669). [PROPOSED] The KMS
rejects any revocation, suspension or destruction whose stated reason is billing or licensing (`KMS_REASON_REJECTED`).

### 3.9 Key policy

[ARCH] Profile changes use the same signed, versioned policy and audit path as other security changes (MVP §15
L1075). Signed records bind namespace, issuer/key version, purpose, policy generation and validity; replay and
rollback are rejected (MVP §10 L728). [PROPOSED] One `KeyPolicyRecord` per (namespace, security domain, purpose),
signed by the namespace NRSK and delivered to clients as SEAM-15 `SignedKeyRecord` type 1:

| Field | Type | Default | Rule |
|---|---|---|---|
| `domain` | `KeyDomain` | — | (scope, security domain or none, purpose) |
| `policy_generation` | `KeyPolicyGeneration` (SEAM-02 §3.8; u64 on the wire) | 1 | strictly increasing; clients reject lower [ARCH] (MVP §10 L728) |
| `allowed_roles` | set of `KmsClientRole` with `KeyOps` per role | purpose table of SEAM-15 §3.4 | the KMS enforces this authoritatively [ARCH] (MVP §10 L708) |
| `modes` | set of `ReleaseMode` | `{leased-working-key}` (software); `{prewrapped-pool}` (HSM without export) | `leased-working-key` only if `export_permitted` [ARCH] (MVP §10 L736) |
| `export_permitted` | bool | true (software); false (HSM) | HSM intermediate leaves the HSM only when deliberately permitted [ARCH] (MVP §10 L736) |
| `all_secrets_in_hsm` | bool | false | true ⇒ local-decryption profiles are rejected at bucket-profile admission [ARCH] (MVP §10 L736) |
| `max_ttl_ms` | u32 | 900 000 (`standard`), 300 000 (`strict`) | SEAM-15 §3.11.3; final values in M0 [ARCH] (MVP §3 L278) |
| `revocation_class`, `confirm_within_ms` | enum, u32 | `standard`, 0 | `strict` requires `confirm_within_ms` > 0 |
| `rate` | `{leases_per_s u32, unwraps_per_s u32, burst u32}` | 200, 2 000, 4× | per namespace [ARCH] per-namespace rate limits (CONF §5.4 L225) |
| `pool` | `{target u16, refill_at u16, max_batch u16}` | 64, 16, 256 | mode 2 only [ARCH] bounded pool (MVP §10 L641) |
| `required_transport` | `ProfileRef` | namespace profile | a session below it is refused [ARCH] (MVP §10 L730) |
| `wrap_algs` | set of u16 | `{aes256-kwp-ctx-v1}` | SEAM-15 registry |
| `destroy_approvals` | u8 | 2 | §3.20 |
| `not_before`, `not_after` | SEAM-06 `UnixMillis` each | signing leader's `QualifiedNow.lower`, +365 d | KMS re-signs before expiry |
| `signatures` | list | ECDSA P-384 (M1) [PROPOSED] (OD-KEY-08); + ML-DSA-65 (M2) [ARCH] (MVP §10 L715; §21 L1572) | both required when the migration profile names both [ARCH] (MVP §10 L715) |

### 3.10 Lease decisions (server side of SEAM-15 §3.13)

[ARCH] At every key acquisition or renewal check current authorization/revocation and issue only the permitted
bounded lease over the qualified PQ channel or authenticated development IPC (MVP §3 L276). Check recipient
identity, device admission, current namespace/purpose policy and bounded lease validity (MVP §3 L269). Key
issuance/renewal needs a current quorum-authorized policy decision; a stale leader or minority cannot extend leases
(MVP §10 L676). Validate namespace/purpose/current authority on every pooled operation and completion, including HSM
sessions (MVP §10 L667). Mandatory release fields: actor/namespace/purpose, key version, recipient evidence, lease
expiry and revocation (ADMIN §9.4 L316). An admission result is never treated as a transferable bearer decryption key,
and roots are never released to lb/storage (MVP §3 L276). Production service credentials, namespace grants and data
keys stay unavailable until the independently authorized admission path succeeds (ADMIN §1.1 L46); no new
credentials, keys or capabilities are issued before admission, and existing leases stay bounded after an admission
failure (MVP §18 L1323).

[PROPOSED] **Decision at apply time.** A lease (or renewal, pool batch, remote unwrap) is a log entry. The leader
does cheap session-level checks, proposes `IssueLease`, and the state machine evaluates the policy-dependent checks
deterministically at the entry's log position on every member. The grant exists only if the entry commits and its
apply result is `Granted`. Because a minority or deposed leader cannot commit, it cannot grant or renew; because a
revocation committed earlier in the log is visible at apply, a known revocation stops every later grant. The lease
record and its K1 audit record are written by the same entry, so the audit is durable before material is released.

```rust
// crates/nv-stx-kms-core/src/policy.rs
pub struct SessionFacts {                         // fixed at HELLO, re-verified on certificate/admission change
    pub recipient: Recipient,                     // node_id, admitted_role (SEAM-02 ServiceRole), role (KmsClientRole, SEAM-15 §3.4), instance_id, instance_generation, admission_id, client_spki_sha256
    pub admission_expires: UnixMillis,            // SEAM-13 decision not_after_ms; compared with a QualifiedNow.upper, so uncertainty only shortens
    pub evidence_expires: UnixMillis,             // (0.2) earliest expiry of the device evidence and collateral the admission rests on (SEAM-13); row 9
    pub admission_feed_generation: u64,
    pub scope: SessionScope,                      // = SEAM-02 NamespaceScope: one session per namespace scope (SEAM-15 OD-KEY-06 (a))
    pub node_mode: NodeMode, pub development_epoch: u64, // row 2b, decided at HELLO; not read by decide_lease and (0.7) not carried in the IssueLease entry
    pub transport: KeyTransportReport,            // SEAM-15 §3.19, as observed by this member
}
pub struct LeaseProposal {                        // log entry payload (encrypted under SEK)
    pub request_id: KeyRequestId, pub body_digest: [u8; 32], // body_digest serves RequestDedup, not decide_lease
    pub lease_id: LeaseId,                        // (0.2) Acquire: a fresh ID drawn by the leader through the kernel route (OD-KMS-27, closed); Renew: the lease renewed
    pub session: SessionFacts,
    pub kind: LeaseKind,                          // Acquire | Renew | DekBatch{count, bep, suite_code, wrapped_digest} (0.3) | Unwrap{items} (0.4) | Rewrap{to, items} (0.5)
    pub domain: KeyDomain, pub selector: KeySelector, pub ops: KeyOps, pub mode: ReleaseMode,
    pub requested_ttl_ms: u32,
    pub leader_received_at: QualifiedNow,         // SEAM-06 interval at the leader; audit, and rows 2 and 9 use its upper bound
                                                  // so every member decides alike; it can only deny or shorten, never extend a lease
}
pub enum LeaseDecision { Granted { record: LeaseRecord, renew_after_ms: u32 }, Denied(KeyStatus, DenyDetail),
    Unwrapped { items: Vec<Result<UnwrapGrant, UnwrapRefusal>>, issued: AuthorityStamp, audit: AuditIndex }, // (0.4)
    Rewrapped { items: Vec<Result<RewrapGrant, RewrapRefusal>>, issued: AuthorityStamp, audit: AuditIndex } } // (0.5)
pub struct DenyDetail { pub row: DenyRow, pub code: Option<&'static str> } // the §3.10 row that refused; SEAM-20 code where one applies (row 12)
pub trait StateView { /* read-only projections of the applied state at the entry's log position; list below */ }
pub fn decide_lease(view: &impl StateView, p: &LeaseProposal) -> LeaseDecision; // pure; identical on every member
```

As built (#1469) [PROPOSED]: `StateView::read_fault()` has no default. When a state read failed while deciding, the
entry is refused, whatever the rows said, with `DenyRow::StateFault` and `UNAVAILABLE` carrying `KMS_STATE_CORRUPT`.

[PROPOSED] (0.2) **Apply-time evaluation.** `decide_lease` decides rows 1, 2 (expiry re-check), 2a, 3, 4, 5, 6, 8, 9
and 12, **in table order, returning the first refusal**, so every member refuses with the same status and row. It
first refuses a malformed proposal (`requested_ttl_ms = 0`, empty `ops`, `ops` outside the purpose's ops:
`PROTOCOL_VIOLATION`; `domain.scope ≠ session.scope`: `NAMESPACE_MISMATCH`). The rest of row 2 (signature, audience,
SPKI), row 2b (session, at HELLO), row 7 (consensus), rows 10-11 (leader pre-checks committed as facts) and row 13
(response) are decided elsewhere. `StateView` gives: the authority ID; the applying entry's `AuthorityStamp` and
K1 `AuditIndex`; the current `RevocationSeq`; the K1 audit reserve tier; whether an admission is in `AdmissionFloor`;
the time until which the verifier feed counts as fresh (none ⇒ stale, refused); the domain projection (state,
restore phase, security domains, `required_transport`); the policy projection (`policy_generation`, `allowed_roles`,
`modes`, `export_permitted`, `max_ttl_ms`, `required_transport`, and (0.3) `pool.max_batch`); the current version of a
`KeyDomain`; a key version **looked up within one namespace scope** by `(key_id, version)`; (0.3) a
`BucketEncryptionProfile` looked up within one namespace scope (its security domain, suite code and (0.4) suite
version); a lease by `(scope, lease_id)`; whether the instance is assigned to the namespace; the LB's configured
purposes; whether the recipient is the admitted restore target. `LeaseKind` is `Acquire | Renew` (0.2), `DekBatch`
(0.3), `Unwrap` (0.4, "Remote unwrap" below) and `Rewrap` (0.5, "Same-profile rewrap" below).

[PROPOSED] (0.3) **Pool batches** (`IssueDekBatch`, SEAM-15 mode 2). Random DEKs cannot be drawn at apply, where every
member must decide alike, so **the leader generates the batch and wraps it before proposing**, under the exact key
version it resolved (`selector = Exact`; a `CurrentForWrite` batch proposal is refused). The proposal carries
`DekBatch { count, bep, suite_code, wrapped_digest }`; the plaintext DEKs stay in the proposing leader's locked memory
and never enter the log, so only that leader answers (row 13); if it loses leadership the batch is lost and the
client's retry yields a new batch (SEAM-15 `IssueDekBatch`: not idempotent). `wrapped_digest` = SHA-256(`count` u16 ‖
for each item: length u16 ‖ `wrapped_dek_value`), big-endian, recorded in `LeaseRecord.pool` for audit. Shape
(`PROTOCOL_VIOLATION`): `ops = WRAP` exactly, `mode = prewrapped-pool`, `count` in `1..=min(256, pool.max_batch)`.
Row 5 adds the BEP: missing in the session's namespace (another namespace's BEP reads as missing) or bound to another
security domain is `NAMESPACE_MISMATCH`; a BEP whose `suite_code` is `none` (0x0201) or 0x0000 is refused
(`ENVELOPE_INVALID`): a `none` bucket never receives payload keys (SEAM-02 INV-DM-13, INV-DM-14); a `suite_code` other
than the BEP's is `ENVELOPE_INVALID`. Row 6 requires the
wrapping version to be `Active` at apply (§3.7: no `IssueDekBatch` on `DecryptOnly`), so a rotation between wrapping and
apply refuses the batch. A batch is never a restore-staging lease (row 3), and a pool lease is not renewed
(`PROTOCOL_VIOLATION`): its DEKs end with it, and a new batch replaces it. The grant records
`pool = {count, wrapped_digest}`.

[PROPOSED] (0.4) **Remote unwrap** (`UnwrapDeks`, SEAM-15 mode 2 cold reads). The proposal carries
`Unwrap { items }`, each item `UnwrapItem { bep, key_context: [u8; 40], wrapped_dek_value, record_id }` in request
order; the decision is `Unwrapped { items, issued, audit }`, one entry per item in the same order, each
`Ok(UnwrapGrant { key: KeyRef, wrap_context: WrapContext, record_id })` or `Err(UnwrapRefusal { status: KeyStatus,
step })`. The step names the per-item check that refused, for the K1 record and tests; the client receives only the
status. No lease record is written; one K1 record in the same entry covers every item, and the responding member
unwraps the granted items after commit and returns them only in `SECRET_BODY` (row 13). `UnwrapDeks` is safe
(SEAM-15 §3.13): it has no `RequestDedup` row, and a retry is a new entry with its own K1 record.
- **Whole-entry checks** (`Denied`, the first refusal in table order). Shape (`PROTOCOL_VIOLATION`): `ops = UNWRAP`
  exactly, `mode = prewrapped-pool`, 1..=64 items (SEAM-15 §3.24), and a purpose that requires a security domain
  (SEAM-15 §3.4; `object-record` today): a namespace-wide purpose such as `backup-wrap` releases a working key, never
  remote unwraps. `selector`, `requested_ttl_ms` and `lease_id` are not read for this kind (the `requested_ttl_ms = 0`
  refusal applies to the lease kinds). Rows 1, 2, 2a, 3, 4, 5 (the request domain's security domain), 8 and 12 run as
  for leases, except that row 3 admits only `Active`: a remote unwrap is a data-path grant, never a restore-staging
  lease (§3.8). Row 9 has no clamp, but its evidence term still applies: evidence possibly expired at
  `leader_received_at.upper` is `DENIED_ADMISSION`. Row 6 runs per item.
- **Per-item checks**, in this order; an item's refusal leaves the other items to proceed:
  (a) the KEY_CONTEXT decodes (SEAM-15 §3.7.1), else `ENVELOPE_INVALID`; (b) its BEP equals the item's `bep`, else
  `ENVELOPE_INVALID`; (c) its purpose equals the request domain's purpose and (d) its `key_provider_id` names this
  authority, else `NAMESPACE_MISMATCH` (row 5); (e) the BEP exists **in the session's namespace** (another
  namespace's reads as missing) and is bound to the request's security domain, else `NAMESPACE_MISMATCH`, and its
  suite is neither `none` (0x0201) nor 0x0000, else `ENVELOPE_INVALID`; (f) the WRAPPED_DEK decodes (SEAM-15 §3.7.4),
  else `ENVELOPE_INVALID`, and its `RELEASE_MODE` is `prewrapped-pool`, else `MODE_NOT_PERMITTED` (a mode-1 envelope
  is unwrapped locally); (g) the wrapping version named by the WRAPPED_DEK is looked up **within the session's
  namespace** (row 6: the client's key ID is only a lookup handle, and another namespace's key is `KEY_UNAVAILABLE`,
  like a missing one); a version of the same namespace with another security domain, purpose or authority is
  `NAMESPACE_MISMATCH`; `Active` and `DecryptOnly` pass (§3.7), `Revoked` is `KEY_REVOKED`, any other state
  `KEY_UNAVAILABLE`; (h) `WrapContext v1` is derived by the KMS from the session scope, the BEP record's security
  domain, suite code and suite version, and the item's KEY_CONTEXT and WRAPPED_DEK (SEAM-15 §3.7.2), else
  `ENVELOPE_INVALID`. The grant's `key` is the version record's `KeyRef`, never the client's bytes.

[PROPOSED] (0.5) **Same-profile rewrap** (`RewrapEnvelopes`, SEAM-15 §3.13; only within an unchanged provider and
profile [ARCH] (MVP §10 L643, L742), §3.7). The proposal carries `Rewrap { to, items }`, each item
`RewrapItem { key_context: [u8; 40], wrapped_dek_value }` in request order; the decision is
`Rewrapped { items, issued, audit }`, each item `Ok(RewrapGrant { source: KeyRef, target: KeyRef, source_context:
WrapContext, target_context: WrapContext, release_mode })` or `Err(RewrapRefusal { status, step })` (the step is for
the K1 record and tests; the client receives the status). No lease record is written, one K1 record covers the
entry, and there is no `RequestDedup` row (the op is safe). After commit the responding member opens each granted
DEK under `source` with `source_context` and wraps it under `target` with `target_context` (row 13); the new
WRAPPED_DEK keeps the item's `wrap_alg` and `RELEASE_MODE` and, in M1, carries no `KEY_RECORD_SIG_ALG` (required from
M2, SEAM-15 §3.7.4) and no `RELEASE_TRANSPORT` (no key was released). The client stores it as a SEAM-03 superseding
envelope with the record's unchanged KEY_CONTEXT (SEAM-15 §3.7.1). No DEK leaves the KMS.
- **Whole-entry checks** (`Denied`, first refusal in table order). Shape (`PROTOCOL_VIOLATION`): `ops = WRAP |
  UNWRAP` exactly (the KMS unwraps the source and wraps the target), 1..=64 items (SEAM-15 §3.24), and a purpose that
  requires a security domain (as for `Unwrap`). `mode`, `selector`, `requested_ttl_ms` and `lease_id` are not read:
  the release mode is each item's own. Rows 1, 2, 2a, 3 (`Active` only: never a restore-staging grant, §3.8), 4 (the
  role's allowed ops contain `WRAP | UNWRAP`), 5 and 12 run as for leases, and row 9's evidence term applies without
  a clamp. Row 8 runs per item.
- **Per-item checks**, in this order; an item's refusal leaves the others to proceed:
  (a) the KEY_CONTEXT decodes, else `ENVELOPE_INVALID`; (b) its purpose equals the request domain's and (c) its
  `key_provider_id` names this authority, else `NAMESPACE_MISMATCH`; (d) its BEP exists **in the session's
  namespace** (another namespace's reads as missing) and is bound to the request's security domain, else
  `NAMESPACE_MISMATCH`, and its suite is neither `none` (0x0201) nor 0x0000, else `ENVELOPE_INVALID`; (e) the
  WRAPPED_DEK decodes (unknown sub-TLVs refused), else `ENVELOPE_INVALID`; (f) row 8: its `RELEASE_MODE` is in the
  policy's `modes`, else `MODE_NOT_PERMITTED`, so the KMS never mints an envelope under a mode the policy no longer
  permits; (g) `to` is later than the source version, else `PROTOCOL_VIOLATION`: a rewrap moves forward along the
  lineage; (h) the source version (the WRAPPED_DEK's key ID and version) is looked up **within the session's
  namespace** (another namespace's key is `KEY_UNAVAILABLE`, like a missing one); a version of the same namespace
  with another security domain, purpose or authority is `NAMESPACE_MISMATCH`; `DecryptOnly` passes (§3.7: the only
  rewrap source), `Revoked` is `KEY_REVOKED`, any other state, `Active` included, is `KEY_UNAVAILABLE`; (i) the
  target is the same key ID at `to`, looked up the same way: missing is `KEY_UNAVAILABLE`, another domain or
  authority `NAMESPACE_MISMATCH`, `Active` passes (§3.7: the only rewrap target), `Revoked` is `KEY_REVOKED`, any
  other state `KEY_UNAVAILABLE`; one key ID is one lineage, so provider, purpose, domain and wrap construction are
  unchanged (§3.7); (j) both `WrapContext v1` values are derived by the KMS from the session scope, the BEP record's
  security domain, suite code and suite version, the KEY_CONTEXT and the WRAPPED_DEK, the target's with
  `key_version = to` and the same `key_id` and `wrap_alg` (SEAM-15 §3.7.2), else `ENVELOPE_INVALID`. A `wrap_alg`
  other than the lineage's fails integrity when the member opens the source at row 13.

[PROPOSED] (0.2) **Renewal.** A `Renew` needs an `Active` lease `lease_id` in the session scope with the same
recipient (`node_id`, `instance_id`, `role`) and the same key, ops and mode as the proposal; a missing or
non-`Active` lease, or one possibly expired (`leader_received_at.upper ≥ issued_at.lower + ttl_ms`, so uncertainty
only denies), is `LEASE_UNKNOWN`, and differing fields are `PROTOCOL_VIOLATION`. Every apply-time row then runs again
against the lease's key version; the renewed record keeps `lease_id`, takes `renewals + 1` and the new `issued`,
`issued_at` and `ttl_ms`. A row 9 clamp that leaves no lease time is refused: `DENIED_ADMISSION` when the evidence
term is 0, `DENIED_POLICY` when the policy's `max_ttl_ms` is 0. An `Acquire` whose `lease_id` already names a lease
of the scope is `PROTOCOL_VIOLATION`.

| # | Check (SEAM-15 §3.13 row) | Where | Failure (`KeyStatus`) | Tag |
|---|---|---|---|---|
| 1 | Negotiated TLS version/suite/group meets the scope's required transport profile | session (at HELLO) and apply (policy may have tightened) | `TRANSPORT_PROFILE_MISMATCH` | [ARCH] (MVP §10 L714, L730) |
| 2 | Admission decision: verifier signature, audience `kms`, subject SPKI = client certificate, role and scope covered, not expired | session; expiry re-checked at apply: `leader_received_at.upper < admission_expires` | `DENIED_ADMISSION` | [ARCH] (MVP §3 L269, L276; §18 L1323) |
| 2a | Admission not in the replicated `AdmissionFloor` family; verifier feed not older than `max_feed_staleness` (SEAM-13 default 120 s) | apply / leader pre-check | `DENIED_ADMISSION` | [ARCH] known revocation stops new grants (MVP §3 L278); staleness bound SEAM-13 |
| 2b | `node_mode` and trust domain match the authority (`prod` authority refuses `development`) | session | `DEVELOPMENT_MODE_CONFLICT` | [ARCH] (PDE §3 L64; ADMIN §9.5 L336) |
| 3 | Domain state `Active`, or `Restoring` (`Staging`) for a restore-scoped staging lease only (§3.8) | apply | `NAMESPACE_INACTIVE` | [ARCH] (MVP §6 L464); staging exception [PROPOSED] (MVP §14 L1011) |
| 4 | Declared `KmsClientRole` is permitted for the admitted SEAM-02 `ServiceRole` (SEAM-15 §3.4) and listed in `allowed_roles` for the purpose and ops; instance assigned to the namespace (assignment set delivered by the agent descriptor) | apply | `DENIED_ROLE` | [ARCH] (MVP §10 L708) |
| 5 | Security domain and BEP belong to the namespace and name this authority | apply | `NAMESPACE_MISMATCH` | [ARCH] (MVP §10 L732) |
| 6 | Selected key version belongs to (namespace, domain, purpose); its state permits the ops (§3.7 table). (0.2) The version is looked up only within the session's namespace scope, so another namespace's key is indistinguishable from a missing one (`KEY_UNAVAILABLE`); `NAMESPACE_MISMATCH` is only for a version of the same namespace with another security domain, purpose or authority | apply | `NAMESPACE_MISMATCH` / `KEY_REVOKED` / `KEY_UNAVAILABLE` | [ARCH] (MVP §10 L732; §18 L1319); no cross-namespace disclosure (MVP §6 L413) |
| 7 | Entry committed by the current quorum | consensus | `NOT_AUTHORITATIVE {leader_hint}` | [ARCH] (MVP §10 L676) |
| 8 | Mode permitted by the policy (`export_permitted`) | apply | `MODE_NOT_PERMITTED` | [ARCH] (MVP §10 L736) |
| 9 | `ttl = min(requested, policy.max_ttl, admission remaining, evidence/collateral age remaining)`, remaining times measured from `leader_received_at.upper` (`evidence_expires` for the evidence term); `renew_after = ttl × U(0.5, 0.7)` seeded by `(node_id, lease_id)`, exactly: `x` = the first 8 bytes, big-endian, of SHA-256(`"nvkms-renew-v1"` ‖ node_id ‖ lease_id), `renew_after_ms = ⌊ttl_ms × (5000 + ⌊2000·x / 2^64⌋) / 10000⌋` in integer arithmetic (0.2) | apply | clamp | [ARCH] bounded lease (MVP §3 L269); stagger (MVP §10 L740); formula [PROPOSED] |
| 10 | Namespace token bucket and provider/HSM budget | leader pre-check (token bucket state is leader-local; HSM budget is provider-local) | `RATE_LIMITED` / `OVERLOADED` + `retry_after_ms` | [ARCH] (MVP §10 L641, L740; CONF §5.4 L225) |
| 11 | `RuntimePolicyAdvisor` / `SecuritySignalSource` denial (SEAM-26) | leader pre-check, committed as an advisory denial fact | `DENIED_POLICY` | [ARCH] advice may only add denial, never release keys (CPD §4 L178; NVI L129) |
| 12 | Audit record in the same entry; K1 audit family not at the SEAM-18 §3.9 `mutation-floor` or `recovery-floor` tier (§3.23) | apply | `UNAVAILABLE` with `TEL_AUDIT_RESERVE_FULL` in its `ErrorStatus` | [ARCH] durable audit (MVP §10 L663); fields (ADMIN §9.4 L316); reserve behaviour (MVP §16 L1195) |
| 13 | Respond: `LeaseGrant` with `AuthorityStamp` of the entry; material unwrapped by the responding member and sent only in a `SECRET_BODY` frame | leader after commit | — | [PROPOSED] |

**Idempotency** [PROPOSED; matches SEAM-15 §3.13 and SEAM-20 §3.15]: `RequestDedup` (family 0x22) maps
`(scope, request_id)` to `(lease_id, body_digest)` for 10 minutes. A retry with the same digest returns the
committed lease (material re-sent by whichever member answers); a different digest returns `REPLAY_REJECTED`. A
leader that loses leadership between commit and response causes a retry that the new leader answers from the
record, so a crash never yields two leases for one request.

**Remote operations.** `UnwrapDeks` items are validated individually: the KMS re-derives `WrapContext v1` from
the item's KEY_CONTEXT and the session scope and never trusts the client's key ID [ARCH] (MVP §10 L667, L732).
`RewrapEnvelopes` runs only within an unchanged provider/profile [ARCH] (MVP §10 L643, L742). `IssueDekBatch`
generates fresh random DEKs each call; a retried call yields a new batch [PROPOSED] (SEAM-15 §3.13).

**Lease bookkeeping** [PROPOSED]:

```rust
pub struct LeaseRecord {                       // struct 0x2220, family 0x20
    pub lease_id: LeaseId, pub key: KeyRef, pub ops: KeyOps, pub mode: ReleaseMode,
    pub recipient: Recipient, pub request_id: KeyRequestId,
    pub issued: AuthorityStamp,
    pub issued_at: QualifiedNow,                // SEAM-06 interval copied from the proposal; audit and bookkeeping only, never extends a lease
    pub ttl_ms: u32, pub renewals: u32,
    pub state: LeaseState,                      // Active | Released | Revoked | Expired
    pub revocation_seq_at_issue: RevocationSeq, pub policy_generation: KeyPolicyGeneration,   // SEAM-02 §3.8
    pub transport_digest: [u8; 32],             // SHA-256 of the canonical KeyTransportReport
    pub pool: Option<PoolInfo>,                 // {count, wrapped_digest} for DEK batches
    pub audit: AuditIndex,
}
```

[PROPOSED] The client enforces its own deadline from its monotonic clock (SEAM-15 INV-KEY-30); the KMS never needs to expire
a lease to make it unusable. For its own decisions (destruction, retirement, status counts) the KMS treats a lease
as possibly live until its current `QualifiedNow.lower` passes `issued_at.upper + ttl` (the interval replaces a
separate clock-uncertainty margin; SEAM-06 §3.15). While its own trusted time is unavailable, it treats every
lease as possibly live. After any leader change, it treats every lease as possibly live until at least `max_ttl`
after the new leader's election (conservative). Records are removed 1 hour after that bound.

[PROPOSED] (0.7) **Canonical encodings.** `LeaseProposal` (the `Command::IssueLease` payload) and `LeaseRecord` (the
family 0x20 value) are DM-CBE/1 (SEAM-02 §3.16) as below; the bytes are the plaintext before SEK encryption
(§3.12). Struct codes: `LeaseRecord` `0x2220` (§3.12); `LeaseProposal` `0x2280`, in a new block `0x2280-0x229F`
(0.9 narrows it from `0x2280-0x22FF`; `0x22A0-0x22BF` holds KMS documents, §3.14) for replicated command payloads, so that the `0x22 ‖ family` convention of the state-store records stays free. The
embedded values below have no struct header and appear only inside these two structs; SEAM-15 §3.3 gives
`KeyDomain`, `KeyOps`, `KeySelector`, `AuthorityStamp` and the `KeyPurpose`/`ReleaseMode`/`KmsClientRole` codes;
SEAM-06 §3.15.4 gives `QualifiedNow` (48 B); `KeyRef v1` (`0x1501`) and `KeyTransportReport` (`0x1502`, v1 or v2) keep
their own headers.

[PROPOSED] (0.12, D35.2) `SessionFacts.transport` embeds `KeyTransportReport v1` or `v2` (SEAM-15 §3.19, 0.13); the
report's own header carries its version, so `LeaseProposal` stays schema version 1, and a stored v1 report re-encodes
to the same bytes, so `transport_digest` never changes. A leader embeds a v2 report only when the authority's
`min_software` (Meta `0x7F`, §3.14 encoding) is at or above the first release that decodes v2. An older member
therefore refuses to unseal (INV-KMS-29) instead of failing to apply a committed entry. No `nv-stx-kms` release exists
before WP-D3-14, so its first release already decodes v2.

| Value | Fields in order |
|---|---|
| `LeaseProposal` 0x2280 v1 | `request_id`(16) ‖ `body_digest`(32) ‖ `lease_id`(16) ‖ `session` ‖ `kind` ‖ `domain` (`KeyDomain`) ‖ `selector` (`KeySelector`) ‖ `ops` (`KeyOps`) ‖ `mode` (`ReleaseMode`) ‖ `requested_ttl_ms` u32 ‖ `leader_received_at` (`QualifiedNow`) |
| `SessionFacts` (embedded) | `recipient` ‖ `admission_expires` i64 ‖ `evidence_expires` i64 ‖ `admission_feed_generation` u64 ‖ `scope` (`NamespaceScope`, 32) ‖ `transport` (`KeyTransportReport` v1 or v2, 0.12); `node_mode` and `development_epoch` are decided at HELLO and not carried |
| `Recipient` (embedded, 92 B) | `node_id`(16) ‖ `admitted_role` (SEAM-02 `ServiceRole`, u16) ‖ `role` (`KmsClientRole`) ‖ `instance_id`(16) ‖ `instance_generation` u64 ‖ `admission_id`(16) ‖ `client_spki_sha256`(32) |
| `LeaseKind` (enum u16) | `0x0001` `Acquire`; `0x0002` `Renew`; `0x0003` `DekBatch` = `count` u16 ‖ `bep`(16) ‖ `suite_code` u16 ‖ `wrapped_digest`(32); `0x0004` `Unwrap` = items; `0x0005` `Rewrap` = `to` u64 ‖ items |
| items | u32 count, then the items in request order (a sequence: order kept, duplicates allowed); a count above 64 (SEAM-15 §3.24) or above what the remaining bytes can hold is refused before any allocation; 0 decodes (`decide_lease` refuses it) |
| `UnwrapItem` (embedded) | `bep`(16) ‖ `key_context`(40) ‖ `wrapped_dek_value` (u16 length + bytes) ‖ `record_id`(16) |
| `RewrapItem` (embedded) | `key_context`(40) ‖ `wrapped_dek_value` (u16 length + bytes) |
| `LeaseRecord` 0x2220 v1 | `lease_id`(16) ‖ `key` (`KeyRef v1`, 96) ‖ `ops` ‖ `mode` ‖ `recipient` ‖ `request_id`(16) ‖ `issued` (`AuthorityStamp`) ‖ `issued_at` (`QualifiedNow`) ‖ `ttl_ms` u32 ‖ `renewals` u32 ‖ `state` ‖ `revocation_seq_at_issue` u64 ‖ `policy_generation` (`KeyPolicyGeneration`, non-zero u64) ‖ `transport_digest`(32) ‖ `pool` (`Option<PoolInfo>`) ‖ `audit` u64 |
| `LeaseState` (enum u16) | `0x0001` `Active`; `0x0002` `Released`; `0x0003` `Revoked`; `0x0004` `Expired` |
| `PoolInfo` (embedded) | `count` u16 ‖ `wrapped_digest`(32) |

Variant code `0x0000` and every unlisted code are refused; codes are append-only. A decoder refuses, in order: a
different (or invalid) struct code, then a schema version other than 1; malformed DM-CBE (truncation, trailing
bytes, a zero ID, a bad `bool` or `Option` tag, an item count over the limit or the input); an unknown variant code;
then each embedded value's own rules (`KeyRef v1`, the `KeyDomain` security-domain column, `KeyVersion ≥ 1`,
`QualifiedNow`, `KeyTransportReport` v1 or v2, non-zero generations). A decoded value is therefore one its constructors
accept, every value has exactly one encoding, and decoding an encoding gives the value back. The values inside
`key_context` and `wrapped_dek_value` are opaque here; `decide_lease` parses them. Golden vectors:
`crates/nv-stx-kms-core/tests/vectors/lease-cbe-v1.txt`, generated by the independent reference
`tools/fixture-ref/lease_cbe_ref.py`.

### 3.11 Revocation, authority stamps and epochs

[ARCH] Known revocation stops new grants immediately and a timeout never extends existing leases (MVP §3 L278).
Minorities must not renew leases or roll back revocation; valid cached worker leases obey the documented deadline
(MVP §18 L1321). Revocation invalidates caches and active capabilities within a documented deadline (MVP §10 L645).

| Item | Rule | Tag |
|---|---|---|
| `RevocationSeq` | authority-wide u64; each `RevocationRecord` (family 0x30) commits `seq + 1` with items `{scope?, lease_ids?, key_ref?, purpose?, admission_id?, recipient?, reason}` | [PROPOSED] |
| Reasons | `security_incident`, `key_compromised`, `admission_revoked`, `namespace_suspended`, `member_removed`, `policy_change`, `operator_request`; never `billing`/`license` | [ARCH] for the exclusion (ADMIN §7 L239; MKT L669) |
| Verifier feed | the KMS leader ingests `RevocationFeed` deltas (SEAM-13 `WatchRevocations`) as `IngestAdmissionRevocations` entries; the affected admissions enter `AdmissionFloor` (family 0x31) and get a `RevocationRecord` | [ARCH] admission revocation stops new grants (MVP §3 L278); [PROPOSED] ingestion |
| Notice fan-out | after apply, every member pushes `RevocationNotice` (SEAM-15 §3.14) to the sessions it hosts within 1 s; unacked notices are retried until the session closes | [PROPOSED] target; deadline formula SEAM-15 §3.11.3 |
| `AuthorityStamp` | `{term u64, commit_index u64, member_id}` (SEAM-15); `term = (authority_epoch << 40) \| raft_term` so a restored authority (§3.21) always compares higher than any stamp a client saw before; requires `authority_epoch < 2^24` and `raft_term < 2^40` (a member that would exceed either refuses to campaign and raises `KMS_STATE_CONFLICT`; restore refuses an epoch that would overflow) | [PROPOSED] (OD-KMS-07) |
| Restore jump | a restored authority sets `RevocationSeq = backup_seq + 2^32` and answers every reconnect with `resync = true` | [PROPOSED]; serves [ARCH] no rollback of revocation (MVP §18 L1321) |
| `ConfirmLeases` | answered from applied state; a member whose applied index lags the leader's commit index by more than 5 s answers `NOT_AUTHORITATIVE` | [PROPOSED] |
| Development revocation (`kms-feasibility key-revoke`, #1479) | WP-M0-16 test tooling, never packaged. `key-revoke --state-dir D --version N --ausk-public P --share-fd F...` unseals with k shares (§3.14 "As built"). It commits the revocation in the state store first (`Store::transition_version` to `Revoked`, `RevocationSeq + 1`, one transaction), then marks its own `feasibility/keys.v1`, and only then prints `verdict=REVOKED`. Every refusal prints `verdict=NOT_REVOKED` and exits 2, including a store held open by a running `nv-stx-kms serve`. Nothing queues or retries a refused revocation: stop `serve` and run the command again | [PROPOSED] |

### 3.12 State store: families, key encoding, values

[ARCH] KMS bootstrap credentials, trust anchors, encrypted key state and recovery records live on independent
DPU-local storage with protected independent backups, recoverable without S3, the storage TiKV/PD deployment, the
console or the same KMS key that is needed to open them (MVP §10 L678). A maintained consensus/storage
implementation is selected at M0 for the scoped policy/key-reference journal and snapshots (MVP §10 L676).
[PROPOSED] The state store is an embedded replicated KV under the selected library (OD-KMS-02), on the member's own
state device under `/var/lib/nv-stx/kms/` (development profile: `/var/lib/nv-stx/dev/kms`; paths owned by SEAM-19;
never on a CP-014 pool (SEAM-04), a TiKV device or a host-exported disk).

As built [PROPOSED] (#1469, #1479): the single-member store is one redb file, `<state-dir>/state/kms-state.redb` (`state::store::STORE_FILE`). The unseal manifest is `<state-dir>/unseal/manifest.v1` (§3.14), and both directories are 0700.
- **Creation.** Only `Store::genesis` creates the file, and it refuses a directory that already holds one. Today the only genesis is the development tool's (`kms-feasibility genesis`, WP-M0-16). It refuses before writing anything when `state/` already exists, and it writes the authority, its sealed AuSK and the development facts while the SEK and the AuSK are still in memory.
- **No re-creation.** `Store::open` and `nv-stx-kms serve` never create a store. An absent file, an emptied one (no Meta) or one with no applied entry is `StoreError::Uninitialized`, reported as `KMS_STATE_CORRUPT` (`serve` exits 78), because a re-created store would hold no revocation (INV-KMS-06).
- **One writer.** A store held open by a running `serve` refuses a second writer (the redb file lock).

```rust
// crates/nv-stx-kms-core/src/state/machine.rs
pub enum Command {                                   // the only things that change KMS state
    InitAuthority(Genesis), SetAuthorityPolicy(AuthorityPolicy), RotateSek { gen: SekGeneration },
    AddMember(MemberJoin), PromoteMember(KmsMemberId), RemoveMember(KmsMemberId),
    ChangeOfficerSet(OfficerSetChange), RecordRecoveryTest(RecoveryTestResult),
    AdmitProvider(ProviderAdmission), DisableProvider(CustodyProviderId),
    EnsureDomain(DomainCreate), SetDomainState(DomainStateChange), RegisterSecurityDomain(SdCreate),
    PutPolicy(SignedKeyPolicy),
    CreateLineage(LineageCreate), AddVersion(VersionCreate), TransitionVersion(VersionTransition),
    IssueLease(LeaseProposal), ReleaseLeases(Vec<LeaseId>), Revoke(RevocationRecord),
    IngestAdmissionRevocations(FeedDelta),
    CreateApproval(ApprovalRequest), Decide(ApprovalDecision),
    RecordBackup(BackupRecord), RewrapProgress(RewrapReport),
    AuditOnly(AuditRecord),                           // e.g. downgrade rejected, unseal ceremony events
    SealAuditBatch(SealedAuditBatch),                 // SEAM-18 AuditBatch v1 over an AuditIndex range (§3.23)
    AckAuditBatch { sink: ExportSinkId, batch_seq: u64, batch_digest: [u8; 32] },   // SEAM-18 sink ID; AuditAck::Durable only (§3.23)
}
pub struct Entry { pub commands: Vec<Command>, pub audit: Vec<AuditRecord> } // applied atomically
```

**Key encoding** (`schemas/records/kms/families.v1.toml`) [PROPOSED]: `family u8 ‖ fields`, IDs 16 B,
integers big-endian, so byte order is the iteration order and one namespace is one contiguous prefix range
(`family ‖ tenant ‖ namespace`), which makes a namespace-scoped export or restore a prefix scan [ARCH basis: scoped
restore per namespace, never rewinding others (MVP §14 L1011)].

| Family | Name | Key layout | Value (struct code) | Encrypted |
|---|---|---|---|---|
| 0x01 | Authority | `01` | `AuthorityRecord` 0x2201 | SEK |
| 0x01 | Authority (AuSK, #1469) | `01 ‖ "ausk" ‖ key_id` | `AuskRecord` 0x2206: the AuSK PKCS#8 under `kms-kwp-ctx-v1` (SEK, `SealContext` 0x0201, `key_class` 6, `key_version` 1, zero tenant, namespace, hierarchy and `recovery_generation`) | SEK (key additionally SEK-wrapped) |
| 0x02 | Member | `02 ‖ member_id` | `MemberRecord` 0x2202 | SEK |
| 0x03 | Officer | `03 ‖ officer_id` | `OfficerRecord` 0x2203 | SEK |
| 0x04 | Provider | `04 ‖ provider_id` | `CustodyProviderRecord` 0x2204 | SEK |
| 0x05 | AuthorityEscrow | `05 ‖ recovery_generation u64 ‖ secret_kind u16 ‖ secret_generation u64` | `EscrowRecord` 0x2205 | plaintext structure, wrapped secret (also in the unseal manifest) |
| 0x10 | Domain | `10 ‖ tenant ‖ namespace` | `NamespaceKeyDomainRecord` 0x2210 | SEK |
| 0x11 | SecurityDomain | `11 ‖ tenant ‖ namespace ‖ security_domain` | `SecurityDomainRecord` 0x2211 | SEK |
| 0x12 | Policy | `12 ‖ tenant ‖ namespace ‖ security_domain ‖ purpose u16` | `SignedKeyPolicy` 0x2212 | SEK |
| 0x13 | Lineage | `13 ‖ tenant ‖ namespace ‖ key_id` | `KeyLineageRecord` 0x2213 | SEK |
| 0x14 | Version | `14 ‖ tenant ‖ namespace ‖ key_id ‖ version u64` | `KeyVersionRecord` 0x2214 | SEK (material additionally wrapped) |
| 0x15 | NamespaceEscrow | `15 ‖ tenant ‖ namespace ‖ recovery_generation u64` | `EscrowRecord` 0x2205 | SEK (NSK additionally ARR-wrapped) |
| 0x16 | RewrapCampaign | `16 ‖ tenant ‖ namespace ‖ campaign_id` | `RewrapCampaign` 0x2216 | SEK |
| 0x17 | TrustKey | `17 ‖ tenant ‖ namespace ‖ signer_key_id` | `NamespaceTrustKeyRecord` 0x2217 | SEK |
| 0x18 | BucketProfile (#1469) | `18 ‖ tenant ‖ namespace ‖ bep_id` | the BEP projection that pool batches and unwraps check, 0x2218 | SEK |
| 0x19 | Assignment (#1469) | `19 ‖ tenant ‖ namespace ‖ node_id ‖ instance_id` | an instance assigned to the namespace from the agent descriptor (§3.10 row 4), 0x2219 | SEK |
| 0x20 | Lease | `20 ‖ tenant ‖ namespace ‖ lease_id` | `LeaseRecord` 0x2220 | SEK |
| 0x21 | LeaseByRecipient | `21 ‖ node_id ‖ instance_id ‖ lease_id` | empty (index) | — |
| 0x22 | RequestDedup | `22 ‖ tenant ‖ namespace ‖ request_id` | `{lease_id, body_digest, until}` 0x2222 | SEK |
| 0x23 | LeaseExpiry (#1469) | `23 ‖ remove_at (ordered i64) ‖ tenant ‖ namespace ‖ lease_id` | empty (index), so removing expired lease records is a prefix range scan | — |
| 0x30 | Revocation | `30 ‖ revocation_seq u64` | `RevocationRecord` 0x2230 | SEK |
| 0x31 | AdmissionFloor | `31 ‖ admission_id` | `{reason, feed_generation}` 0x2231 | SEK |
| 0x31 | AdmissionFloor (feed watermark, #1469) | `31` alone | the verifier-feed watermark 0x2232: the last ingested feed generation (never decreases) and `valid_until` (the ingesting entry's leader time plus the staleness bound, SEAM-13 default 120 s) | SEK |
| 0x40 | Approval | `40 ‖ approval_id` | `ApprovalRecord` 0x2240 | SEK |
| 0x50 | Backup | `50 ‖ backup_id` | `BackupRecord` 0x2250 | SEK |
| 0x60 | Audit | `60 ‖ audit_index u64` | `AuditRecord` 0x2260 `{scope, event: bytes}`: `event` is the exact `nvstx.audit.v1` protobuf event (SEAM-18 §3.5) as an opaque byte field, never re-encoded | SEK |
| 0x61 | AuditCursor | `61 ‖ sink_id` (SEAM-18 `ExportSinkId`, SEAM-02 0x00A5; the K1 stream is the only audit stream in this store, so the SEAM-18 key `(sink, stream)` reduces to `sink_id`) | `AuditCursorRecord` 0x2261 `{last_durable_batch_seq u64, batch_digest[32]}`: the SEAM-18 §3.8 R2 cursor, advanced only by `AckAuditBatch` on `AuditAck::Durable` for that exact `batch_digest` | SEK |
| 0x62 | AuditBatch | `62 ‖ batch_seq u64` | `AuditBatchRecord` 0x2262: every SEAM-18 `AuditBatch` v1 field except `events`, whose exact bytes are the family 0x60 events of the batch's `AuditIndex` range (R1 copy, SEAM-18 §3.8) | SEK |
| 0x7F | Meta | `7F ‖ name` | format version, registry digests, `min_software`. As built (#1469): `7F‖"store_format"`, a bare big-endian u16 that every format reads; `7F‖"store"`, `StoreMetaRecord` 0x227F (`min_software` and the last applied stamp); `7F‖"store_sig"`, written in the same transaction as every `store` write | plaintext, signed by AuSK. `7F‖"store_sig"` holds the `RecordSignature` list (the manifest form, §3.14; 1..=2 entries, ML-DSA-65 at M2) over `"nvstx-kms-store-meta-v1" ‖ store_format u16 ‖ StoreMetaRecord`. It is verified against the pinned AuSK keys before unseal, and the store fails closed (`KMS_STATE_CORRUPT`, quarantine) on an empty pinned set or a missing, malformed, unpinned or invalid signature |

**Values** [PROPOSED]: DM-CBE/1 struct (SEAM-02 §3.16: struct code + schema version + fields) then
`kms-store-gcm-v1` under the current SEK generation. A value whose struct code or schema version is unknown makes
the member refuse to unseal (`KMS_STATE_FORMAT_UNKNOWN`) [ARCH] unknown required ⇒ reject (MVP §4 L333, L339).
Consensus metadata kept by the library (term, vote, commit index, membership) stays plaintext so sealed members can
vote and store entries; every entry payload (`Entry`) is encrypted under SEK; snapshot chunks (≤ 1 MiB) likewise.
Snapshots are taken every 10 000 entries or 64 MiB of log, whichever first [PROPOSED; measured in M0].

**Family `0x1A` VersionSealLog** [PROPOSED] (#1683 5630872d0): key `1A ‖ tenant ‖ namespace ‖ key_id ‖ version u64`, value struct `0x221A`, under the SEK like every value.
- **Content.** The value is `complete` (bool), a u32 count ≤ 1024, and the 12-byte `kms-store-gcm-v1` nonces, in write order, of every write of that version's `KeyVersionRecord` while it held key material. It holds no ciphertext and nothing derived from a key.
- **Writes.** Each such write appends its nonce in the same transaction. A version created with the log starts complete. A version with no log (written before this family existed) gets an incomplete one at its next write. A write past 1024 nonces clears `complete` and drops nothing.
- **Retention.** The log is kept after destruction, so the §3.20 erasure proof can be run again.
- **Older stores.** A store created before this family has no such table, which is not an error. The `KeyVersionRecord` bytes are unchanged.

`MemberRecord` (0x2202) [PROPOSED]: `member_id, node_id, role (Learner|Voter), state (Joining|Active|Removing|
Removed), site/rack/server/power (SEAM-11 inventory at join), admission_id, kms_cert_spki_sha256, listeners
{client, peer} (SEAM-12 IDs), software_digest, hardening_digest, joined_stamp`. Removed member IDs are never reused.

`OfficerRecord` (0x2203) [PROPOSED]: `officer_id, principal_id (SEAM-14), share_index u8 (1..=n), recovery_generation,
state (Active|Removed), enrolled_audit`. No officer secret is ever stored.

### 3.13 Consensus, membership and `nvkms-peer/1`

[ARCH] Three independent members for a one-member-loss target across three racks for a one-rack-loss target where
those racks exist; five members for two losses; placement and backend survival are separate checks; one physical
card/server is one voter regardless of process or namespace count; no bespoke consensus protocol (MVP §10 L676).
Admit KMS peers before replication/unseal (MVP §3 L269). Software-profile keys replicate only to admitted members
over the required PQ channel (MVP §10 L680).

```rust
// crates/nv-stx-kms-core/src/consensus/engine.rs: the adapter boundary over the M0-selected library
pub trait ConsensusEngine: Send + Sync {
    async fn propose(&self, sealed_entry: Vec<u8>) -> Result<Committed, KmsError>;     // returns (term, index)
    async fn read_index(&self) -> Result<LogPosition, KmsError>;                        // linearizable reads
    fn status(&self) -> ConsensusStatus;          // role, term, commit/applied index, voters, leader, lag per peer
    async fn change_membership(&self, c: MembershipChange) -> Result<Committed, KmsError>; // learner→voter, remove
    async fn transfer_leadership(&self, to: KmsMemberId) -> Result<(), KmsError>;
    fn set_campaign_allowed(&self, allowed: bool); // false while sealed (OD-KMS-16)
}
```

**Peer protocol `nvkms-peer/1`** (`schemas/rpc/kms/v1/peer.proto`) [PROPOSED]: listener `kms.peer` 7461 on the
`KmsPeer` plane (SEAM-12), TLS 1.3 with the authority's transport profile, mTLS with `kms`-plane certificates
(SEAM-13 `kms-mtls-v1`), ALPN `nvkms-peer/1`. Frame header identical in shape to SEAM-15 §3.12.3 (24 bytes,
big-endian) with magic `4E 56 4B 50` ("NVKP"); `SECRET_BODY` (flag `0x0002`) rules of SEAM-15 apply.

| `frame_type` | Name | Body | Notes |
|---|---|---|---|
| 0x01 / 0x02 | `PEER_HELLO` / `PEER_HELLO_ACK` | `{authority_id, epoch, member_id, node_id, admission_result, software_digest, store_format, engine_id+version, features, sealed: bool, last_applied: (term, index), trust_domain}` | Nothing else flows before both sides accept |
| 0x10 | `CONSENSUS` | opaque library message bytes | after admission only |
| 0x11 / 0x12 | `SNAPSHOT_CHUNK` / `SNAPSHOT_ACK` | `{snapshot_id, offset u64, last bool, bytes ≤ 1 MiB (already SEK-encrypted)}` | resumable |
| 0x20 | `UNSEAL_REQUEST` | `{member_id, recovery_generation_known, sek_generation_known, nonce[32]}` | sent by a sealed member |
| 0x21 | `UNSEAL_TRANSFER` | `{arr, recovery_generation, sek[] by generation, nonce echo}` | `SECRET_BODY`; only to an admitted voter/learner in committed membership |
| 0x30 | `MEMBERSHIP_NOTICE` | `{change, stamp}` | closes sessions of removed members |
| 0x40 / 0x41 | `GOAWAY` / `SESSION_ERROR` | as SEAM-15 | |
| 0x50 / 0x51 | `PING` / `PONG` | `{nonce u64}` | |

Peer admission checks before any `CONSENSUS` frame [ARCH] (MVP §3 L269, L274) [PROPOSED list]: `kms`-plane chain
valid; admission decision for role `kms` current and not in `AdmissionFloor`; `member_id` present in committed
membership (or an approved pending join); not a removed ID; same `authority_id` and `epoch`; same trust domain;
negotiated TLS profile verified; hardening digest equal to the committed `MemberRecord`.

**Member join** [ARCH] (MVP §3 L274; §17 L1202) [PROPOSED sequence]:

```mermaid
sequenceDiagram
    participant SA as Security admin + KMS admin (nv-stxctl)
    participant AG as nv-stx-agent on new KMS card
    participant V as nv-stx-verifier
    participant L as KMS leader
    participant N as nv-stx-kms on new card
    AG->>AG: hardening preflight (SEAM-19 record)
    AG->>V: device evidence, kms service CSR (SEAM-13)
    V-->>AG: device + service admission (role kms), kms-plane certificate, svc leaf (role kms) for verifier.api
    SA->>L: AddMember request (kms-admin) via KmsAdmin
    L->>L: create approval; placement check (SEAM-11 KmsMembers)
    SA->>L: Approve (security-admin, not the requester)
    L->>L: commit AddMember as learner
    N->>L: PEER_HELLO (admission_result, sealed=true)
    L->>L: peer admission checks
    L-->>N: snapshot chunks, log (SEK-encrypted)
    N->>L: UNSEAL_REQUEST
    L-->>N: UNSEAL_TRANSFER (ARR, SEK) over hybrid TLS
    N->>N: open store, unseal NSKs, verify commitments, catch up
    L->>L: commit PromoteMember (voter)
```

[ARCH] A replacement card receives fresh admission and never inherits the failed card's authority from copied
state; restoring data keys never needs the old card's private key (ADMIN §9.4 L319; MVP §17 L1202). [PROPOSED] A
replacement is a new `KmsMemberId`; the failed member is removed first (or concurrently when quorum allows) and
its ID tombstoned; no state copied from the failed card is trusted (`KMS_MEMBER_NOT_ADMITTED`).

[PROPOSED] Placement claims follow SEAM-11: three voters in three racks ⇒ `rack-level`; fewer racks ⇒
`server-level` with an explicit label (OD-TOP-19); one card ⇒ `single-failure-domain` (development only).

### 3.14 Seal states, unseal and escrow

[ARCH] Do not place the automatic unseal secret beside the encrypted database; a TPM may assist local unseal but a
device-bound blob is never the only recovery copy; support remote authenticated recovery/unseal with the configured
administrator approval quorum; never expose recovery secrets in CLI arguments, logs or console responses; rebooting
all members together requires this independent unseal path (MVP §10 L678).

```mermaid
stateDiagram-v2
    [*] --> Uninitialized
    Uninitialized --> Sealed: InitAuthority (genesis, then immediately Unsealed) or joined as learner
    Sealed --> Unsealing: officer ceremony started / UNSEAL_REQUEST sent / TPM bundle opened
    Unsealing --> Unsealed: ARR reconstructed, commitments match, store opens, NSKs unwrap, floors pass
    Unsealing --> Sealed: ceremony expired or failed (shares zeroized)
    Unsealed --> Sealed: SealMember, admission lost, process restart, quarantine
    Sealed --> Quarantined: rollback detected, format unknown, hardening failed, admission revoked
    Quarantined --> Sealed: security-admin clears after investigation
    Unsealed --> Decommissioned: RemoveMember completed (state zeroized)
    Decommissioned --> [*]
```

| Seal state | Votes / stores log | Leads | Serves `nvkms/1` | Serves admin | Secrets in memory |
|---|---|---|---|---|---|
| Uninitialized | no | no | no | `InitAuthority` (local) and status only | none |
| Sealed | yes, after peer admission | no | `HELLO` answered with `KMS_SEALED` → client sees `KEY_UNAVAILABLE` | member status, unseal shares, recovery test refused | none |
| Unsealing | yes | no | as Sealed | ceremony progress | submitted shares (locked memory) |
| Unsealed | yes | yes | yes | all | ARR, SEK generations, NSKs, NRKs, KEK/working-key cache |
| Quarantined | no | no | no | status only | none |

**Escrow** (`schemas/records/kms/escrow.v1.md`) [PROPOSED]:

```rust
pub struct EscrowRecord {                       // struct 0x2205
    pub scope: EscrowScope,                     // Authority | Namespace(NamespaceScope)
    pub secret_kind: SecretKind,                // Sek | Nsk | Canary
    pub recovery_generation: RecoveryGeneration,
    pub secret_generation: Option<SekGeneration>,   // Some only for Sek; u64 in contexts and keys, absent = 0 (§3.6)
    pub wrapped: Vec<u8>,                       // kms-kwp-ctx-v1(ARR, EscrowContext, secret)
    pub commitment: [u8; 32],                   // HMAC-SHA-256(secret, "nvstx-kms-commit-v1" ‖ EscrowContext)
}
pub struct UnsealManifest {                     // /var/lib/nv-stx/kms/unseal/manifest.v1 (+ family 0x05 copy)
    pub authority_id: KeyAuthorityId, pub epoch: AuthorityEpoch,
    pub recovery_generation: RecoveryGeneration, pub threshold: u8, pub share_count: u8,
    pub officers: Vec<(OfficerId, PrincipalId, u8 /* share x */)>,
    pub arr_commitment: [u8; 32],               // HMAC-SHA-256(ARR, "nvstx-kms-commit-v1" ‖ ArrCommitContext 0x0102, §3.6)
    pub sek_escrows: Vec<EscrowRecord>, pub canary_escrow: EscrowRecord,
    pub min_software: ReleaseFloor, pub store_format: u16,
    pub signatures: Vec<RecordSignature>,       // AuSK over the signing input below (checked before unseal against the pinned AuSK keys, #1479); 0.9: a list
}
pub struct ReleaseFloor { pub artifact_name: ArtifactName, pub security_version: u32 }   // SEAM-19 anti-rollback
pub struct RecordSignature { pub sig_alg: SigAlg, pub signer_key_id: KeyId, pub signature: Vec<u8> } // SEAM-15 §3.18
```

[PROPOSED] (0.9) **Canonical encodings.** `EscrowRecord` and `UnsealManifest` are DM-CBE/1 (SEAM-02 §3.16) as below;
`EscrowRecord` keeps `0x2205` (§3.12 family 0x05), and `UnsealManifest` is `0x22A0`, in a new block `0x22A0-0x22BF`
for KMS documents outside the state store (neither the `0x22 ‖ family` convention nor the `0x2280` command block).
IDs are 16 bytes (`KeyAuthorityId`, `OfficerId`, `PrincipalId`, the AuSK `key_id`); embedded `EscrowRecord`s keep their
own struct headers, as `KeyRef v1` does.

| Value | Fields in order and rules |
|---|---|
| `EscrowRecord` 0x2205 v1 | `scope` (u16: `0x0001` Authority; `0x0002` Namespace ‖ `NamespaceScope` 32) ‖ `secret_kind` u16 (`0x0001` SEK, `0x0002` NSK, `0x0003` canary: the `EscrowContext` codes) ‖ `recovery_generation` u64 ‖ `secret_generation` (`Option<u32>`, `0x00` or `0x01` ‖ non-zero u32; any other tag is malformed) ‖ `wrapped` (40: `kms-kwp-ctx-v1` of a 32-byte secret) ‖ `commitment` (32). SEK ⇔ Authority and `Some`; canary ⇒ Authority and `None`; NSK ⇒ Namespace and `None` |
| `UnsealManifest` 0x22A0 v1 | `authority_id` (16, non-zero) ‖ `epoch` u32 ‖ `recovery_generation` u64 ‖ `threshold` u8 ‖ `share_count` u8 ‖ `officers` (u32 count, then `officer_id` (16) ‖ `principal_id` (16) ‖ `share_x` u8) ‖ `arr_commitment` (32) ‖ `sek_escrows` (u32 count 1..=64, then `EscrowRecord`s) ‖ `canary_escrow` (`EscrowRecord`) ‖ `min_software` (`artifact_name`: u8 length ‖ bytes matching SEAM-19's `[a-z0-9-]{1,64}`; `security_version` u32, SEAM-19's anti-rollback counter for that name) ‖ `store_format` u16 (non-zero) ‖ `signatures` (u32 count 1..=2, then `sig_alg` u16 (SEAM-15 §3.18 `SigAlg`) ‖ `signer_key_id` (16, non-zero) ‖ `signature` (u16 length + bytes, non-empty)) |
| Manifest rules | `1 ≤ threshold ≤ share_count ≤ 16` (the production floors `k ≥ 2`, `n ≥ 3` are checked at genesis and unseal, not at decode, because development uses `k = n = 1`); exactly `share_count` officers, strictly ascending by `share_x` in `1..=share_count`, with distinct non-zero IDs; every SEK escrow is SEK, Authority, at the manifest's `recovery_generation`, strictly ascending by `secret_generation`; the canary escrow is canary, Authority, same `recovery_generation`; each `sig_alg` at most once |
| Signing input | `"nvstx-kms-unseal-manifest-v1"` ‖ the manifest bytes from the struct header up to, not including, the `signatures` count. Every signature covers the same input; the prefix separates it from every other AuSK use |
| Refusal order | struct code, schema version (INV-KMS-34); truncated, trailing or malformed bytes; a count above its bound or above what the remaining bytes can hold (before any allocation); unknown enum codes (scope, secret kind, `SigAlg`); then the rules above. An encoder refuses every value a decoder would refuse |

The manifest is non-secret: it holds only wrapped material and commitments, so a sealed member can run the ceremony
without reading SEK-encrypted state. It lives on the KMS state device in a directory separate from the store files
[PROPOSED]; it is not an unseal secret [ARCH distinction (MVP §10 L678)].

**Unseal paths** [PROPOSED]:

| Path | When | Steps | Authority |
|---|---|---|---|
| U1 peer unseal | one member restarts while an unsealed admitted peer exists | `UNSEAL_REQUEST` → peer admission checks → `UNSEAL_TRANSFER` (ARR + SEK generations) → open store → unwrap NSKs from escrow → catch up | already-trusted peers [ARCH] (MVP §3 L274); PQ channel [ARCH] (MVP §10 L680) |
| U2 officer ceremony | all members sealed (full restart), or policy `peer_unseal = false` | k officers submit shares (below) → reconstruct ARR → verify `arr_commitment` → unwrap SEK → open store → verify manifest signature and `min_software` → unwrap NSKs; the first unsealed member then serves U1 to the others | configured approval quorum [ARCH] (MVP §10 L678) |
| U3 TPM-assisted | `kms-custody-tpm-bootstrap` only, after qualification | TPM unseals LBK under the measured policy → unwrap the member's bundle (ARR) → as U2 from "verify"; TPM commands, PCR selection and sealing APIs: qualify in M0 against the exact BSP (TPM presence on fsp01 not probed) | [ARCH] optional, measured unseal policy, pinned release, never isolates running keys from the trusted OS (MVP §10 L673, L694, L698) |
| U4 development auto-submit | `kms-custody-colocated-dev` only | the PDK session submits the single development share (k = n = 1) after each restart through the same ceremony API | [ARCH] real implementation in development (PDE §2 L35) |

**As built** [PROPOSED] (#1479 a187f97d8, WP-D3-14; `nv-stx-kms-core::seal::unseal::{unseal_sek, open_store}`, shared by `nv-stx-kms serve`, its officer ceremony and the `kms-feasibility` tool). The U2 steps run in this order, which differs from the table above: the manifest signature is checked against the pinned AuSK before any share is used, not after the store opens.

1. The caller decodes `<state-dir>/unseal/manifest.v1` and checks its `min_software` against its own artifact (`serve` accepts the artifact names `nv-stx-kms` and `kms-feasibility` at a `security_version` no higher than its own).
2. `Store::verify_sealed` checks Meta's AuSK signature against the pinned keys, then the store format and release floor, with no SEK. The store must hold an applied entry.
3. The manifest's AuSK signatures are checked against the same pinned keys, and its `authority_id` against the store's.
4. `shamir::combine_verified` rebuilds ARR inside a locked arena slot and checks each candidate against `arr_commitment` in place. Fewer than k shares, or a corrupt set, refuses.
5. Every SEK escrow is unwrapped under ARR straight into a slot of the SEK arena and checked against its commitment, then the canary escrow. ARR and the canary are then dropped and zeroized.
6. `Store::unseal_ausk` opens the SEK-sealed AuSK (§3.12 family `0x01`) into a locked slot, then `Store::open` and `Store::verify_records` run (INV-KMS-29).

No NSK escrow is unwrapped yet. Any refusal leaves the member sealed; `serve` exits 78 and logs the SEAM-22 code where one applies.

Memory (INV-KMS-31): ARR, each SEK generation and the AuSK live only in locked, `MADV_DONTDUMP` arena slots. `SekSource` lends a SEK only to a closure (`with_current`, `with_generation`), and HKDF-Extract over the SEK is computed by hand, so no heap copy of the SEK is made. An arena that cannot be created or locked refuses unseal and genesis; nothing falls back to pageable memory. Copies kept inside the crypto library remain SEAM-15 OD-KEY-23 residuals.

`serve` has two start forms:
- `nv-stx-kms serve --config FILE`, the unit's form, always starts sealed and is unsealed by the officer ceremony over the supervisor socket.
- The flag form takes `--share-fd N` once per share, k in all. Descriptors 0-2 and repeats are refused when the arguments are parsed. Each share is read through `/dev/fd/N` as exactly 33 bytes (`x ‖ y`), never from an argument. With shares, this form opens the store before anything listens; without them it starts sealed.

In either form steps 1-3 run before `kms.local` is bound.

**Officer ceremony** [PROPOSED; ARCH rules cited]:

```mermaid
sequenceDiagram
    participant O as Officer i (nv-stxctl, share from fd/TTY)
    participant AG as nv-stx-agent on KMS card (node authority, mgmt TLS)
    participant K as nv-stx-kms (Sealed)
    O->>AG: authenticate (local principal or recovery identity; hybrid TLS group verified)
    O->>AG: POST S/kms/members/{id}/unseal-shares {ceremony_id?, share}
    AG->>K: SCC KmsAdmin SubmitUnsealShare (principal, officer_id, share in locked buffer)
    K->>K: officer in manifest, share x matches officer, not already submitted
    K-->>AG: {ceremony_id, received k_so_far of k, expires_at} (never echoes share)
    Note over K: when k shares held: Lagrange-combine, check arr_commitment; on mismatch try subsets to name the bad share
    K->>K: unwrap SEK, open store, verify manifest signature, min_software floor, epoch
    K->>K: unwrap every current NSK escrow; zeroize shares; state Unsealed
    K-->>AG: Readiness (ready) (SEAM-17 §3.21.1 SCC)
```

| Rule | Tag |
|---|---|
| Shares are read by `nv-stxctl keys unseal-share submit` from a TTY without echo or `--share-fd N`; a secret-looking argument is rejected | [ARCH] (MVP §10 L678); command and flag spellings are SEAM-17's (SEAM-17 §3.21.3, §3.24.1) |
| Every network hop carrying a share uses TLS 1.3 with the authority's admitted hybrid group, verified after the handshake; the agent-to-KMS hop is the local SCC socket | [ARCH] every key-bearing hop protected (MVP §10 L730); [PROPOSED] application to shares |
| Shares are submitted only to the KMS card's own management endpoint; the console channel and the cluster router never carry them | [ARCH] no recovery secrets in console responses (MVP §10 L678); [PROPOSED] routing rule |
| Submitted shares live only in locked, non-dumpable memory, expire after 30 min, and are zeroized on completion, expiry, abort or process exit; they are never persisted, logged, traced or audited (audit records only officer ID, ceremony ID, outcome) | [ARCH] (MVP §10 L678; §16 L1097); [PROPOSED] window |
| An officer's management session alone cannot unseal; the share is the second factor, and k distinct officers are required | [ARCH] approval quorum (MVP §10 L678) |
| A member refuses to unseal when its binary is older than `min_software` or its store epoch/term is older than a peer's committed state | [ARCH] refuse old-image/policy rollback (MVP §18 L1321) |
| Production requires `k ≥ 2`, `n ≥ 3`, `k ≤ n ≤ 16`; development allows `k = n = 1` | [PROPOSED] |

**Share delivery and officer-set change** [PROPOSED]: at genesis and on every officer-set change the KMS generates a
new ARR (new `RecoveryGeneration`), re-wraps SEK and every NSK under it, writes a new manifest, and opens a
delivery ceremony in which each officer fetches their share exactly once (`nv-stxctl keys officer receive-share
--out-fd N`, a hand-written command in SEAM-17 §3.24.2, written only to a descriptor or a 0600 file, never to the
terminal). The new generation becomes current only after a recovery test with k officers passes and a KMS
backup under the new generation completes; until then the previous generation stays valid. Old generations are
deleted from the live state after that, but officers keep old shares while any retained KMS backup still uses
that generation (status lists them).

**Protected recovery test** [ARCH] (MVP §15 L1075) [PROPOSED mechanism]: an unsealed member opens a test ceremony;
k officers submit shares; the KMS reconstructs a candidate ARR, unwraps only the canary escrow, compares its
commitment, zeroizes everything and records `RecordRecoveryTest {generation, officers, outcome, at}`. It never
changes seal state or keys. A failed share is attributed to its officer without revealing the share.

### 3.15 Authority genesis

[ARCH] Already trusted peers and an independently authorized security-administrator bootstrap admit KMS/verifier
members; a requester cannot approve itself (MVP §3 L274). Register KMS site/rack/server/power identities through
enrollment (MVP §10 L667). Pin trust roots through authenticated enrollment (MVP §10 L728).

[PROPOSED] Genesis sequence:

1. The first KMS card is enrolled (SEAM-23), passes the hardening preflight, and the verifier admits the device and
   the `kms` service identity (SEAM-13). The verifier already exists; it does not depend on the KMS [ARCH] (MVP §3 L274).
2. A security administrator signs an `AuthorityGenesis` document (canonical DM-CBE, SEAM-13 security-admin
   signature): `{trust_domain, custody ProfileRef, admitted transport profiles, officer principals (n) and
   threshold (k), expected member placement, default AuthorityPolicy, backup destinations, approved release floor}`.
3. A KMS administrator submits `InitAuthority(genesis)` to the card's agent; the agent relays it over the SCC. The
   KMS verifies the signature, the hardening record and its own admission, then generates `KeyAuthorityId`, ARR,
   SEK, AuSK and the canary, commits the genesis entry in a single-member group and writes the manifest.
4. Share delivery ceremony (§3.14). The authority stays `Provisioning`: it answers `HELLO` with `KMS_PROVISIONING`
   and issues no lease until the recovery test passes and the first KMS backup is exported.
5. Members 2 and 3 join (§3.13). The authority descriptor (authority ID, member client endpoints, AuSK public keys,
   `kms` CA reference, admitted profiles) is published into signed desired state for clients (SEAM-15 §3.2,
   SEAM-17 §3.22).

### 3.16 Transport, listeners and sessions (server side)

[ARCH] Authenticated PQ TLS for key/control exchanges; RDMA never used and key memory never exposed to the storage
fabric (MVP §10 L682). TLS 1.3 with hybrid `X25519MLKEM768`, initially `TLS_AES_256_GCM_SHA384`; require an
admitted negotiated group and cipher before credentials or key material are sent (MVP §10 L714). Restrict groups
and verify the negotiated result; preference alone is insufficient (MVP §10 L722). Disable 0-RTT; require an
admitted fresh hybrid exchange on resumption; invalidate tickets on relevant policy/identity changes (MVP §10 L730;
§12 L868).

| Listener (SEAM-12) | Plane | Peers | ALPN | Client auth |
|---|---|---|---|---|
| `kms.client` 7460/tcp | Control | nv-stx-lb (configured ingress purposes), nv-stx-storage (including the `BackupWorker` and `AuditReader` roles inside storage per SEAM-15 OD-KEY-19) | `nvkms/1` | `svc`-plane certificate (SEAM-13) |
| `kms.peer` 7461/tcp | KmsPeer | admitted KMS members only | `nvkms-peer/1` | `kms`-plane certificate |
| `kms.local` (UDS) | Local | colocated development clients | `nvkms/1` | `SO_PEERCRED` + the same TLS contract (SEAM-15 §3.12.1) |
| SCC socket (SEAM-17/19) | Local | the card's nv-stx-agent (the only `KmsAdmin` path) | SCC framing | `SO_PEERCRED` + instance token |

[PROPOSED] (OD-KMS-01, resolved) `KmsAdmin` reaches nv-stx-kms only through the KMS card's `agent.mgmt` and the local
SCC (SEAM-12 §3.14; SEAM-17 §3.21.3). nv-stx-kms binds no administration listener (SEAM-12 INV-NET-36, CT-NET-45),
`kms.client` offers no ALPN other than `nvkms/1`, and nv-stx-agent never opens a `kms.client` session (SEAM-15
OD-KEY-19). Administration therefore stays on the KMS card's management network, apart from the Control-plane key
listener [ARCH] (management-network separation, MVP §10 L665).

[ARCH] `nv-stx-kms` has no `Fabric` or `ClientRdma` binding (SEAM-12 INV-NET-21; MVP §10 L682). [PROPOSED] Server
TLS configuration, built by `cp-022-kms-adapters::tls` and enforced by `nv-stx-kms-core::session` (exact `rustls`
API names verified against the pinned release in M0):

| Setting | Value |
|---|---|
| Protocol versions | TLS 1.3 only |
| Key-exchange groups | exactly the profile's group: `X25519MLKEM768` for `hybrid-kms@1` and `pqc-authenticated-kms@1` |
| Cipher suites | exactly `TLS_AES_256_GCM_SHA384` |
| Client certificate | required; separate verifiers per listener (`svc` CAs for `kms.client`, `kms` CAs for `kms.peer`) |
| Early data | `max_early_data_size = 0` |
| Resumption | the server issues no session tickets and keeps no session cache in M1, so every connection performs a fresh hybrid exchange (OD-KMS-13) |
| Post-handshake check | read negotiated version, suite and group from the TLS library; on mismatch close without application data and commit an `AuditOnly(kms.downgrade.rejected)` entry |
| `pqc-authenticated-kms` (M2) | additionally requires the qualified interoperable PQ (or reviewed composite) certificate path in both directions; `rustls` hybrid key exchange is not assumed to supply ML-DSA certificates; protocol, certificate/trust-chain support and provider signatures are qualified first; no ad hoc signed-JSON handshake [ARCH] (MVP §10 L728) |
| Wire pin | the exact TLS group/wire specification (codepoint and hybrid encoding) is pinned in the compatibility manifest and verified against the pinned `rustls`/`aws-lc-rs` release in M0 [ARCH] (MVP §10 L722) |
| `legacy-classical-only` | only when explicitly selected and audited for an authority as a migration/development profile; never a fallback, never reported as PQ evidence [ARCH] (MVP §10 L730) |

[ARCH] These PQ claims cover key management only; they do not upgrade S3 clients, device boot trust, RDMA fabric
encryption or telemetry to end-to-end PQ security (MVP §10 L730), and PQC-capable KMS software does not make package
signatures, certificates or evidence PQ-compliant (MKT §14 L685). The negotiated key exchange/cipher and
authentication class must be proven through the complete key-bearing path, including proxy/HSM hops, resumption and
provider failover (MVP §18 L1319). Acceptance of the full PQ key-management capability requires a qualified path
using `nv-stx-kms` on dedicated DPUs; an external HSM is optional and needs its own interoperability evidence
(MVP §10 L728).

**HELLO handling** (server half of SEAM-15 §3.12.4) [PROPOSED]: verify the admission result (signature, audience,
SPKI equals the client certificate, role, scope, expiry, `AdmissionFloor`), the trust domain and `node_mode`, the
scope's required transport profile, the protocol version and required features; then answer `HELLO_ACK` with
`authority_id`, the member's current `AuthorityStamp`, the transport report as observed by the server, the custody
profile, limits, `revocation_seq` and catch-up items (or `resync = true`). A sealed member answers
`SESSION_ERROR(KEY_UNAVAILABLE)` with `detail = "kms_sealed"`; a non-leader answers lease methods with
`NOT_AUTHORITATIVE {leader_hint}` (OD-KEY-10).

### 3.17 Custody providers (CP-022) and external HSM/KMS

[ARCH] KMS crypto/PQ protocol and external/hardware integration are CP-022 within the KMS boundary; root custody
policy, key-release authority, quorum/revocation and recovery rules stay retained authority (MVP §20 L1477).
Adapters use an authenticated vendor KMS API, an exact qualified KMIP profile, or PKCS#11 through `cryptoki`;
capabilities are enumerated at enrollment/startup and insufficient providers rejected; each namespace has separate
credentials, token/partition authorization, connection/session pools, handles, trust state and caches; a
caller-supplied key ID is never trusted without the namespace/purpose check (MVP §10 L732). Native adapters cannot
create new release policy or expose root material (MVP §20 L1501).

[PROPOSED] Trait and operation shapes (names verified against SEAM-16 `nv-stx.kms-adapter.v1` at M0):

```rust
// crates/nv-stx-kms-core/src/custody.rs   (implemented by providers/cp-022-kms-adapters; its only kms-core module, SEAM-01 §3.3 [kms-providers])
pub trait CustodyProvider: Send + Sync + 'static {
    fn descriptor(&self) -> &CustodyDescriptor;            // id, class, version, qualified profiles, Arm64 build
    fn capabilities(&self) -> &CustodyCapabilities;        // enumerated at admission and every start
    async fn open_namespace(&self, scope: &NamespaceScope, creds: &ProviderCredentialRef)
        -> Result<NamespaceSession, CustodyError>;         // one session set per namespace, never shared
    async fn execute(&self, s: &NamespaceSession, op: ProviderOperation) -> Result<ProviderResult, CustodyError>;
    async fn health(&self) -> ProviderHealth;              // availability, queue depth, downstream hop protection
}
pub enum ProviderOperation {                               // every variant carries the KeyRef it acts on
    GenerateRoot { key: KeyRef, attrs: RootAttrs },        // HSM: sensitive + non-extractable verified
    GenerateKek { key: KeyRef, parent: KeyRef },
    GenerateWorkingKey { key: KeyRef, kek: KeyRef, exportable: bool },
    Wrap { wrapping: KeyRef, ctx: ContextBytes, secret: SecretRef },
    Unwrap { wrapping: KeyRef, ctx: ContextBytes, blob: Vec<u8> },   // result lands in locked memory
    IssuePoolDeks { kek: KeyRef, wrap_ctx: WrapContextV1, count: u16 },
    UnwrapPoolDek { kek: KeyRef, wrap_ctx: WrapContextV1, wrapped: Vec<u8> },
    Sign { key: KeyRef, alg: SigAlg, msg: Vec<u8> }, PublicKey { key: KeyRef },
    Destroy { key: KeyRef, authorization: DestructionAuthorization },  // §3.20 proof, checked again here
}
pub struct CustodyCapabilities {
    pub key_classes: Vec<KeyClass>, pub wrap_algs: Vec<u16>, pub sig_algs: Vec<u16>,
    pub non_exportable_roots: bool, pub exportable_intermediate: bool,
    pub native_pq: Vec<NativePqMechanism>,                 // ML-KEM-768 / ML-DSA-65 only where the HSM implements them
    pub max_inflight: u32, pub max_sessions_per_namespace: u16, pub unwrap_rate_per_s: u32,   // qualified budget
    pub downstream_hop: Option<HopProtection>,             // KMS-to-HSM protocol, TLS profile, auth class
}
```

[PROPOSED] (1.0, lane nv-stx7, #1563, WP-D3-14 task 4 slice 1) **As implemented in `nv-stx-kms-core::custody`, the
code differs from the sketch above:**
1. `CustodyProvider` is synchronous, because kms-core has no async runtime; the service runs the calls on a blocking
   thread.
2. `execute` is `NamespaceSession::execute` in kms-core, not a provider method. It does the before-and-after re-check
   of the rule below, and providers implement `ProviderSession::perform`.
3. `open_namespace` returns `Box<dyn ProviderSession>`; `NamespaceSession::open(provider, scope, creds)` binds the
   session's scope itself, and a session cannot be cloned or shared.
4. `Wrap` and `Unwrap` take the typed `WorkingKeyWrapContext` (`NXK1` 0x0302), not `ContextBytes`; `Wrap.secret` is
   `&SecretSlot`, and `ProviderResult::Unwrapped` is a locked `SecretSlot`; `GenerateKek` has no `parent` yet.
5. `CustodyCapabilities` so far has `wrap_algs`, `sig_algs` and `non_exportable_roots`; `ProviderClass`,
   `ProviderCredentialRef::None` and `KMS_KWP_CTX_V1 = 0x0101` are named in `custody`.
6. `CustodyError` maps to SEAM-15 `KeyStatus` until the §6 `KMS_*` codes are registered.

| Provider class | Crate/module | Status | Rules |
|---|---|---|---|
| `local-software` | `cp-022-kms-adapters::software` (`aws-lc-rs`) | default, M1 | Roots in locked, non-dumpable memory; encrypted private persistence [ARCH] (MVP §10 L671) |
| `rustcrypto-pqc` | optional, default off (SEAM-01 §3.14; home OD-KMS-19) | development interop only | Not production without reviewed release, vectors, constant-time review, independent review [ARCH] (MVP §10 L724) |
| `pkcs11` | `cp-022-kms-adapters::pkcs11` (`cryptoki ≥ 0.12.1`) | M2 qualification when selected | Arm64 vendor library/ABI/threading/session behaviour and BSP qualified; no x86 host shim [ARCH] (MVP §10 L734) |
| `kmip`, `vendor-api` | feature-gated modules | reserved | Exact qualified profile; labels prove neither PQ mechanisms nor PQ transport [ARCH] (MVP §10 L732) |

| Rule | Tag |
|---|---|
| Every `execute` re-checks that the `KeyRef`'s namespace, domain and purpose belong to the session's namespace before and after the provider call | [ARCH] (MVP §10 L667, L732) |
| HSM roots and native PQ private keys are generated inside the HSM; sensitive/non-extractable attributes and operation permissions are verified at generation and at every start | [ARCH] (MVP §10 L736) |
| HSM keys are represented in state only as `ProviderHandleRef`; key bytes never enter a log entry | [ARCH] (MVP §10 L680) |
| On HSM outage: `KEY_UNAVAILABLE`; never classical negotiation, software root export or indefinite caching | [ARCH] (MVP §10 L740) |
| The KMS-to-HSM hop is reported in `GetCapabilities.downstream_hops`; a hop weaker than a namespace's required profile makes that namespace's provider ineligible | [ARCH] (MVP §10 L730) |
| Network connections to an HSM appliance may be pooled only where the protocol authenticates per-namespace sessions over them; logins, partitions, PKCS#11 sessions and handles are per namespace | [PROPOSED] reconciling MVP §10 L667 (pools may be shared) with L732 (per-namespace pools) (OD-KMS-20) |
| Queues, in-flight requests, sessions and reconnect rates are bounded per namespace and per provider | [ARCH] (MVP §10 L740; §18 L1319) |
| The local software provider makes no hardware non-exportability claim against the trusted OS, and software KMS recovery never pretends an HSM protects its roots | [ARCH] (MVP §10 L680, L736) |
| A shared physical HSM is used only within the existing qualified isolation boundary; a shared external HSM enforces separate per-namespace authorization, and no tenant-wide exported key may unwrap every namespace | [ARCH] (MVP §10 L641, L732) |
| Portable hybrid hardware support or FIPS approval is never inferred from a mechanism name; vendor code runs behind bounded, namespace-private execution with a pinned patched wrapper; vendor mechanism names, attributes and session semantics are qualified in M0/M2 against the exact HSM firmware and Arm64 client, never assumed here | [ARCH] (MVP §10 L734; §23 L1682) |
| Provider credentials (HSM PINs, client keys, API tokens) are held only as protected secret references with create, metadata-only inspect, replace and revoke; they are never read back, logged or placed in a log entry | [ARCH] secret references and no readback (COV §2 L64; MVP §15 L1027); [PROPOSED] application to CP-022 |
| Production builds enable and verify secret zeroization and the required feature set, use OS-backed randomness, exclude deterministic test/hazmat modes, and pin dependencies and native libraries with an SBOM and advisory checks | [ARCH] (MVP §10 L724) |
| HSM-backed custody still needs independent KMS policy-state recovery (§3.21) | [ARCH] (MVP §10 L680) |
| CP-022 depends on `nv-stx-kms-core` only through module `custody` (SEAM-01 §3.3 `[kms-providers]`, CT-WS-37). `custody` holds the types of the sketch above and the re-exports of §3.1, and exposes nothing from `policy`, `revocation`, `state`, `consensus`, `seal`, `admin`, `destroy` or `backup` | [ARCH] adapters create no release policy, and root custody policy, key-release authority, quorum/revocation and recovery rules stay retained authority (MVP §20 L1477, L1501); [PROPOSED] module boundary |

**Algorithm profile** [ARCH] (MVP §10 L710-L724) except where a cell is tagged [PROPOSED]:

| Purpose | Algorithm | Where | Notes |
|---|---|---|---|
| Persistent key wrapping | AES-256 authenticated wrapping under independently generated namespace KEKs | `kms-kwp-ctx-v1`, SEAM-15 `aes256-kwp-ctx-v1` | [PROPOSED] construction (OD-KEY-02) |
| Key establishment | TLS 1.3 `X25519MLKEM768`, `TLS_AES_256_GCM_SHA384` | all listeners | §3.16 |
| Policy/version/recovery record signatures | ML-DSA-65 [ARCH] (MVP §10 L715), delivered with `pqc-authenticated-kms` at M2 [ARCH] (MVP §21 L1572); ECDSA P-384 as the M1 classical signature [PROPOSED] (SEAM-15 OD-KEY-08) | AuSK, NRSK | pure mode and context string per OD-KEY-08; L715 calls ML-DSA-65 the "initial" algorithm while §21 schedules ML-DSA records at M2, so the M1 classical signature is a gap-fill, recorded in OD-KEY-08 |
| Native HSM PQ | ML-KEM-768, ML-DSA-65 where the HSM implements them | `pkcs11` | non-exportable handles; no software fallback |
| Bulk object encryption | AES-256-GCM | never in the KMS | object bytes never traverse the KMS [ARCH] (MVP §10 L663) |

### 3.18 Signed records and trust keys

[ARCH] ML-DSA-65 for key policy and recovery records, verified under namespace-authorized trust keys, with both
classical and PQ signatures when the migration profile specifies both (MVP §10 L715); `pqc-authenticated-kms`
includes ML-DSA verification of key-policy, key-version and recovery records (MVP §10 L728; §21 L1572).
[PROPOSED] chain (envelope and `SigAlg` registry are SEAM-15 §3.18):

| Record | Signed by | Content | Delivered by |
|---|---|---|---|
| Authority trust anchor | — (pinned) | AuSK public keys, `kms` CA reference | signed desired state (SEAM-15 descriptor) |
| `NamespaceTrustKeyRecord` | AuSK | `{scope, signer_key_id, sig_alg, public_key, not_before, not_after, generation}` | `GetVerificationKeys` |
| `KeyPolicyRecord` (type 1) | NRSK | §3.9 | `GetKeyPolicy` |
| `KeyVersionRecord` (type 2) | NRSK | `{KeyRef, state, state_generation, wrap_alg, export_permitted, stamp}` | grant attachment, `GetKey` |
| `RecoveryRecord` (type 3) | NRSK | `{scope, recovery_generation, escrow scheme, k, n, last_recovery_test, last_backup_id}` | `keys` API (display) |

### 3.19 Administration protocol (`KmsAdmin`) and approvals

[ARCH] Remote console and CLI clients perform scoped KMS administration (MVP §3 L140). The `keys` API/CLI exposes
member enrollment/placement, quorum/readiness, independent unseal/recovery status, trust/custody profile,
namespace-scoped provider enrollment and capability checks, KMS/HSM references, PQ profiles, trust roots,
algorithm/key versions, cache leases, rotation/rewrap status, revocation and protected recovery tests; it shows
negotiated transport and actual hardware custody separately and never returns secret key bytes or an unrestricted
HSM handle (MVP §15 L1075). Routes: `/v1/system/key-providers`, `N/key-policies`, `N/keys` with
generate/rotate/revoke/retire/recover actions and audit, KMS member/status/quorum views (ADMIN §4 L150; §9.4
L315; COV §2 L46). The super administrator admits custody adapters; list/get never returns root material (ADMIN §4
L150).

**Envelope** (`schemas/rpc/kms/v1/admin.proto`, Rust in `nv-stx-kms-proto::admin`) [PROPOSED]:

```proto
message KmsAdminRequest {
  uint32 admin_version = 1;                 // 1
  bytes request_id = 2;                     // 16 B, idempotency key (SEAM-20)
  PrincipalContext principal = 3;           // SEAM-02 `PrincipalContext` (semantics SEAM-14): principal_id, roles, session_id, authority (node|cluster)
  bytes authorization_assertion = 4;        // SEAM-14 §3.20.1 `KmsAdminAssertion` (OD-AUZ-27, OD-KMS-15): COSE_Sign1 ES256 by the minter's `svc` leaf (SEAM-13 §3.19.1 `authz-assertion`), audience "kms:<authority_id>", bound to op digest
  oneof scope { Fleet fleet = 5; bytes member_id = 6; NamespaceScope namespace = 7; }
  uint32 op = 8;                            // table below
  bytes op_body = 9;                        // DM-CBE body for the op
  bytes approval_id = 10;                   // when executing an approved request
  bytes trace_context = 11;                 // SEAM-18
}
message KmsAdminResult { uint32 status = 1; bytes body = 2; bytes approval_id = 3; uint64 audit_index = 4; string detail = 5; }
```

Transport [PROPOSED] (OD-KMS-01, resolved): every `KmsAdmin` request reaches nv-stx-kms only through the KMS card's
`agent.mgmt` and the local SCC as `KmsAdmin`/`KmsAdminResult` (SEAM-12 §3.14; SEAM-17 §3.21.1, §3.21.3).
Member-local ops are served by the agent on that card at node authority. Cluster ops dispatched by CP-023 on the
cluster-authority card travel as `ProductDispatch(KmsAdmin)` to a KMS card's `agent.mgmt` (route SEAM-17 §3.21.3,
connection SEAM-12 E-23, client identity the `svc` leaf `plugin-worker/q/cp-023` of SEAM-13 §3.13.1), whose agent relays them over its SCC; a mutating op that
reaches a member which is not the leader is answered `KMS_NOT_LEADER` with a leader hint (§6) and the dispatcher
retries at the leader card's `agent.mgmt`. There is no `nvkms-admin/1` ALPN and no administration traffic on
`kms.client` (§3.16). The KMS verifies the SEAM-14 authorization assertion itself and never accepts a
role from the relay alone. It accepts the signer only as SEAM-13 §3.19.1 defines: an `svc` leaf carried in the COSE
`x5chain` that chains to its current trust bundle and is unrevoked at its feed generation, with role `agent` and this
card's `node_id` for node-authority (member-local) ops, or role `storage` (the process hosting CP-018) for
cluster-authority ops [PROPOSED] (SEAM-14 OD-AUZ-27); this serves [ARCH] "no integration may approve its own identity or key release"
(NVI NVI-12 L91) and "a requester cannot approve itself" (MVP §3 L274). Unseal shares and recovery-test shares use only
the member-local path (§3.14). Routes in the table below follow the SEAM-17 §3.21.3 route registry, in which actions
are path segments (`/rotate`), never a `:rotate` suffix; command-group and flag spellings are SEAM-17's (§3.24), and
SEAM-17 wins on any difference (for example `nv-stxctl keys unseal-share submit --share-fd N`).

| Code | Op | Scope | Role | Approvals (default) | Commit | Route (SEAM-17 §3.21.3 registry) | Stage |
|---|---|---|---|---|---|---|---|
| 0x0101 | `InitAuthority` | member | kms-admin + signed genesis | security-admin genesis signature | yes | `POST S/kms/authority` | M0 proto, DEV-3 |
| 0x0102 | `GetFleetStatus` | fleet | kms-admin, security-admin, read-only | — | no | `GET S/kms/members`, `GET S/kms/quorum` | DEV-3 |
| 0x0103 | `AddMember` | fleet | kms-admin | 1 security-admin | yes | `POST S/kms/members` | DEV-4 |
| 0x0104 | `RemoveMember` | fleet | kms-admin | 1 security-admin | yes | `DELETE S/kms/members/{id}` | DEV-4 |
| 0x0105 | `TransferLeadership` | fleet | kms-admin | — | consensus | `POST S/kms/quorum/transfer` | DEV-4 |
| 0x0106 | `SetAuthorityPolicy` | fleet | security-admin | 1 other security-admin | yes | `PUT S/kms/policy` | M1 |
| 0x0107 | `RotateStateKey` | fleet | kms-admin | — | yes | `POST S/kms/state-key/rotate` | M1 |
| 0x0110 | `ChangeOfficerSet` | fleet | security-admin | k current officers (shares in a test ceremony) | yes | `PUT S/kms/officers` | M1 |
| 0x0111 | `ReceiveOfficerShare` | member | kms-officer (named) | — | audit | `POST S/kms/members/{id}/share-delivery` | DEV-3 |
| 0x0112 | `RunRecoveryTest` / `SubmitRecoveryTestShare` | member | kms-officer | k officers | audit | `POST S/kms/members/{id}/recovery-tests` | DEV-3 |
| 0x0120 | `GetMemberStatus` | member | kms-admin, kms-officer, read-only | — | no | `GET S/kms/members/{id}/status` | DEV-3 |
| 0x0121 | `SubmitUnsealShare` | member | kms-officer | k officers | no (memory) | `POST S/kms/members/{id}/unseal-shares` | DEV-3 |
| 0x0122 | `AbortCeremony` | member | kms-officer, kms-admin | — | no | `DELETE .../unseal-shares` | DEV-3 |
| 0x0123 | `SealMember` | member | kms-admin | — | no | `POST S/kms/members/{id}/seal` | DEV-3 |
| 0x0130 | `AdmitCustodyProvider` | fleet | super-admin | 1 security-admin | yes | `POST S/key-providers` | M1 (software), M2 (HSM) |
| 0x0131 | `GetProviderCapabilities` | fleet | kms-admin, read-only | — | no | `GET S/key-providers/{id}` | M1 |
| 0x0132 | `DisableCustodyProvider` | fleet | super-admin | 1 security-admin; refused while domains depend on it | yes | `DELETE S/key-providers/{id}` | M1 |
| 0x0133 | `EnrollNamespaceProvider` | namespace | key-admin | — | yes | `POST N/key-providers` | M2 |
| 0x0140 | `CreateBackup` / `ListBackups` / `VerifyBackup` | fleet | kms-admin | — | yes | `S/kms/backups` | DEV-3 |
| 0x0141 | `ExportBackup` (stream) | fleet | kms-admin | — | audit | `GET S/kms/backups/{id}/content` | DEV-3 |
| 0x0142 | `RestoreAuthority` | member | kms-admin + security-admin + k officers | as listed | genesis-like | `/v1/recovery` (SEAM-17 §3.19) | DEV-4 |
| 0x0143 | `ImportNamespaceSection` | namespace | key-admin + security-admin | k officers of the source | yes | via SEAM-24 restore | M2 |
| 0x0201 | `EnsureKeyDomain` / `RegisterSecurityDomain` | namespace | CP-023 service principal under namespace key policy, or key-admin | — | yes | internal (namespace/bucket creation) | DEV-3 |
| 0x0202 | `GetKeyDomain` | namespace | key-admin, read-only | — | no | `GET N/keys` | DEV-3 |
| 0x0203 | `SetKeyDomainState` | namespace | CP-023 (suspend/resume/delete; restore promotion start and end, SEAM-24 §3.14.4) | — | yes | namespace lifecycle | M1 |
| 0x0210 | `PutKeyPolicy` / `GetKeyPolicy` | namespace | key-admin | 1 other key-admin when weakening (higher TTL, export on) | yes | `N/key-policies` | DEV-3 |
| 0x0220 | `GenerateKey` / `RotateKey` | namespace | key-admin | — | yes | `POST N/keys`, `POST N/keys/{key_id}/rotate` | DEV-3 |
| 0x0222 | `RevokeKey` | namespace | key-admin, kms-admin | — | yes | `POST N/keys/{key_id}/revoke` | DEV-3 |
| 0x0223 | `RetireKey` / `RecoverKey` / `ReinstateKey` | namespace | key-admin | §3.7 | yes | `POST N/keys/{key_id}/retire`, `/recover`, `/reinstate` | M1 |
| 0x0225 | `RequestKeyDestruction` / `CancelKeyDestruction` | namespace | key-admin | §3.20 | yes | `POST N/keys/{key_id}/destroy`, `/cancel-destroy` | M1 |
| 0x0228 | `ListKeys` / `GetKey` | namespace | key-admin, read-only | — | no | `GET N/keys` | DEV-3 |
| 0x0230 | `ListLeases` / `RevokeLeases` | namespace | key-admin, kms-admin | — | read / yes | `GET N/keys/leases`, `POST N/keys/leases/revoke` | DEV-3 |
| 0x0240 | `StartRewrapCampaign` / `ReportRewrapProgress` / `GetRewrapStatus` | namespace | key-admin / storage service principal / read | — | yes | `N/keys/{key_id}/rewrap` | M1 |
| 0x0301 | `ListApprovals` / `Approve` / `Reject` | any | role named by the approval | — | yes | `S/kms/approvals`, `N/keys/approvals` | DEV-3 |
| 0x0401 | `GetTransportReport` | fleet/namespace | read-only | — | no | `S/key-providers/{id}/transport` | M1 |
| 0x0402 | `ReadAudit` | fleet | SEAM-18 kernel forwarder (`resources::audit::forwarder`) service principal | — | no (reads sealed batches from a `batch_seq`) | internal | DEV-3 |
| 0x0403 | `AckAuditBatch` | fleet | SEAM-18 kernel forwarder service principal | — | yes (`AckAuditBatch`, only for `AuditAck::Durable`) | internal | DEV-3 |

**Approvals** [ARCH] destructive root operations need scoped authorization, audit, retained-data/backup dependency
checks and protected administrative approval (MVP §10 L667); no requester self-approval (MVP §3 L274) [PROPOSED
record]:

```rust
pub struct ApprovalRecord {                        // struct 0x2240
    pub approval_id: KmsApprovalId, pub op: u16, pub op_digest: [u8; 32],   // SHA-256 of canonical request
    pub scope: AdminScope, pub requester: PrincipalId,
    pub required: Vec<ApproverRule>,               // e.g. {role: namespace.key-admin, count: 2, exclude_requester: true}
    pub decisions: Vec<(PrincipalId, Decision, AuditIndex)>,
    pub expires_at: UnixMillis,                    // SEAM-06; default creation + 24 h; expired once QualifiedNow.upper ≥ expires_at
    pub state: ApprovalState,                      // Pending | Approved | Rejected | Expired | Executed
}
```

An approver must hold the named role at decision time, must differ from the requester and from every other approver,
and approves the exact `op_digest`; execution re-checks every guard at apply time. Op `0x0225` keeps its approvals on the version's `DestroyIntent` instead (§3.20, #1683).

### 3.20 Destruction, retention clearance and namespace teardown

[ARCH] Locked versions, required recovery records and key versions block destructive teardown until their lawful
protection ends (MVP §6 L464). Test key deletion refusal for retained data (MVP §18 L1302); attempt destructive key
operations against retained data (MVP §18 L1321). The strict retention profile restricts key-destruction
operations so an API bypass cannot be replaced by a key-delete shortcut (MVP §7 L554). COMPLIANCE protection cannot be
removed by any API, CLI, administrator or break-glass action (MVP §7 L545). Old key versions stay independently
recoverable while objects, WORM versions or backups depend on them, and root deletion or software rollback cannot
bypass retention (MVP §10 L680, L742); retention must hold under forward, backward and uncertain clocks (MVP §18
L1302), which the kernel clearance (SEAM-06) supplies. The confidential plan states the matching test "key loss cannot
silently destroy retained objects" for its own phase (CONF §13.3 L505).

`RequestKeyDestruction` commits a `DestroyIntent` only when every guard passes; the same guards are re-evaluated
when the cooling period ends and in `ProviderOperation::Destroy` [PROPOSED]:

| # | Guard | Source | Failure |
|---|---|---|---|
| 1 | Version state is `Retired` or `Revoked` | §3.7 | `KMS_STATE_CONFLICT` |
| 2 | A current `KeyRetentionClearance {namespace, key_version, checked_protection_generation_watermark}` from the kernel covers this `KeyRef` | SEAM-06 §3.18 | `KMS_RETENTION_BLOCKED` |
| 3 | No data backup (a SEAM-24 `BackupKeyDependency` entry) and no retained KMS backup that must stay restorable depends on the version. There is no operator override: a data-backup dependency ends only when SEAM-24 retires the dependent checkpoints (audited repository thinning after retention ends, including after a policy deletion), which removes the key-dependency index entry; the operator path is to retire those backups first | SEAM-24 §3.12.1; §3.21; [ARCH] keep key versions while backups depend on them (MVP §10 L645, L680) | `KMS_BACKUP_DEPENDENCY` |
| 4 | No lease possibly live (§3.10 bound) | Lease family | `KMS_LIVE_LEASES` |
| 5 | Approvals: `destroy_approvals` (default 2) distinct key admins other than the requester | §3.19 | `KMS_APPROVAL_REQUIRED` |
| 6 | Not restricted by the strict retention profile for this namespace | SEAM-06 `retention-strict` | `KMS_RETENTION_BLOCKED` |
| 7 | Cooling period elapsed (default 7 days; 1-90 configurable; cancellable) | §3.7 | — |
| 8 | Reason is not billing/licensing | §3.8 | `KMS_REASON_REJECTED` |

The guard evaluator as built (#1668, `nv_stx_kms_core::destroy::evaluate`, phases `Request`, `CoolingEnded`,
`ProviderDestroy`) [PROPOSED]:

- Guard 1 depends on the phase. The version must be `Retired` or `Revoked` when `RequestKeyDestruction` commits the
  intent, and `DestroyPending` once cooling ends and in `ProviderOperation::Destroy`. A cancelled intent (the version
  is back in `Retired`) is refused at the later checks.
- Guard 2's clearance is keyed on the exact `KeyRef` (key ID and version) plus the namespace (SEAM-06 §3.18), never
  on the namespace and a bare version number. A missing clearance, or one for another namespace or `KeyRef`, is
  `KMS_RETENTION_BLOCKED`.
- Guard 5 refuses a policy with `destroy_approvals` = 0, so the requester never destroys alone. Approvers are counted
  as distinct principals other than the requester.
- Guard 7 refuses with `KMS_STATE_CONFLICT`: entering or leaving `DestroyPending` before its time is an illegal
  transition. A cooling period outside 1-90 days is refused at every phase. After the request, completion needs the
  qualified time's lower bound to reach `requested_at` + cooling. An overflow or missing trusted time refuses and only
  delays, never passes.
- Guard 8's reasons are the §3.11 `RevocationReason`s, plus `Billing` and `Licensing`, which guard 8 refuses.
- Guards run in table order and the first failure wins.

[PROPOSED] On completion the software blob is replaced by `KeyMaterialRef::Destroyed {commitment}`, every cached copy on every
member is zeroized, and HSM objects are destroyed through the provider. [PROPOSED] Erasure is reported honestly as
`erasure_state = live_destroyed | pending_backup_expiry {kms_backup_ids} | complete`: KMS backups made before
destruction still hold the escrowed version until they are deleted.

**Destruction as built** [PROPOSED] (#1683 5630872d0, WP-D3-14 task 6 slice 2). `nv_stx_kms_core::admin::handle_destroy` for op `0x0225` is the only public path to a destruction write. It is not yet reachable over the SCC, and the `KmsAdminAssertion` check that yields its caller context is still owed (OD-KMS-15).

- **Intent.** `DestroyIntent` sits in `KeyVersionRecord.destroy` (DM-CBE/1, after the `Option` tag `0x01`), in this order:
  - `requester` (16);
  - `reason` (u16, a §3.11 `RevocationReason` code, so billing and licensing can never be stored);
  - `cooling_days` (u32, 1-90);
  - `approvers` (u32 count ≤ 255, then `PrincipalId` (16) ‖ `approved_at` (i64 `UnixMillis`) for each, strictly ascending by ID, never the requester);
  - `stage` (u16: 1 `AwaitingApprovals`; 2 `Cooling`, then `prior` (u16 state code 3 `Retired` or 4 `Revoked`) ‖ `requested_at` (i64)).

  Unknown codes are refused at decode, and the record refuses any state and intent pair that does not fit. Each step reads the version only under the caller's namespace and writes in one store transaction; a refusal writes nothing. While a version holds an intent, its state changes only through these steps.
- **Request before guard 5.** The first `RequestKeyDestruction` runs every guard. If guard 5 is the only failure (`evaluate_except_approvals` passes; it never authorises), the handler writes an `AwaitingApprovals` intent and the version stays `Retired` or `Revoked`. Any other failure writes nothing.
- **Approvals.** Op `0x0225` keeps its approvals on the intent, not in an `ApprovalRecord`.
  - An approver holds `namespace.key-admin`, is not the requester (`KMS_APPROVAL_SELF`) and approves the exact request: the same reason and cooling period, otherwise `KMS_STATE_CONFLICT`. A repeat is idempotent.
  - Each approval records the trusted-time lower bound of its entry. It counts only while `QualifiedNow.upper` < `approved_at` + 24 h (`admin::approvals::APPROVAL_EXPIRY_MS`).
  - An expired approval is kept, and counts again only when the same admin approves afresh.
- **Commit.** The requester's second, identical request runs every guard again with the approvals that still count. On a pass:
  - the version becomes `DestroyPending`;
  - the intent becomes `Cooling` from the entry's `QualifiedNow.upper`;
  - only the approvals that counted are kept. They are frozen, and count without expiry when cooling ends and at the destroy, because cooling lasts at least a day.

  Guard 5 still re-reads the policy's current `destroy_approvals`.
- **Cancel.** A cancel drops an `AwaitingApprovals` intent, leaving the state unchanged, or returns a `Cooling` version to its `prior` state. A `Revoked` version stays `Revoked` (§3.7 diagram), so a cancel never lets `RecoverKey` bypass `ReinstateKey`.
- **Complete.** Completion runs the guards at `CoolingEnded`, and again at `ProviderDestroy` immediately before the write. It replaces the software blob with `KeyMaterialRef::Destroyed {commitment}`, a SHA-256 commitment over a fixed label, the `KeyRef` and the blob, and zeroizes the blob. Provider-held material is refused until CP-022's `ProviderOperation::Destroy` exists.
- **Erasure state.** After completion the handler compacts the redb file and scans its raw bytes for every nonce in the version's `VersionSealLog` (§3.12 family `0x1A`; `Store::prove_erased`).
  - `live_destroyed` is reported only when the log is complete and no logged nonce is found.
  - Anything else reports the new state `pending_compaction {kms_backup_ids}` [PROPOSED]: an incomplete log, a hit, a failed compaction or a failed scan. The store file may still hold a sealed copy that the SEK could open.
  - Precedence is `pending_compaction` > `pending_backup_expiry` > `live_destroyed`. Each pending state lists the backups known to hold the version.
  - `complete` is not produced yet.
  - The proof covers only the store file's bytes. Blocks that the filesystem or the device freed earlier (device remnants) are out of its scope and are not claimed erased.

**Namespace teardown** [PROPOSED order]: `Deleting` domains destroy versions as clearances arrive; NRK, NRSK and NSK are destroyed
last, then the namespace escrow is deleted and the domain is `Tombstoned` forever [ARCH] (MVP §6 L464).

### 3.21 Backup, restore and independent recovery

[ARCH] Keep KMS state on independent DPU-local storage with protected independent backups; recoverable without S3,
TiKV/PD, the console or the same KMS key needed to open them (MVP §10 L678). Test total KMS-card loss and rebuild on
a fresh card without the original hardware key (MVP §10 L680). Recover software keys and policy from independent
protected backups without S3/TiKV or the original card; separately test any HSM/TPM recovery path (MVP §18 L1321).
Preserve recoverable key versions for retained backups (MVP §10 L645). Test key-server recovery and restoration
without the original BlueField card (MVP §14 L1011). `/v1/recovery` restores qualified control/KMS state when
ordinary TiKV/CP-023 service is unavailable (ADMIN §9.4 L320).

**`KmsBackupBundle v1`** (`schemas/records/kms/backup-bundle.v1.md`) [PROPOSED]:

| Part | Content | Protection |
|---|---|---|
| Header | magic `"NVKMSBK1"`, `format_version u16 = 1`, `authority_id`, `epoch`, `backup_id`, snapshot `(term, index)`, `created_at` (SEAM-06 `UnixMillis` + `TimeQuality`), `recovery_generation`, `sek_generation`, `min_software`, section table `{kind, scope, offset u64, len u64, sha256}` | plaintext, signed |
| Escrow block | the unseal manifest of that recovery generation (ARR-wrapped SEK, canary) | ARR (officers) |
| Infrastructure section | authority, members (history only), officers, providers, policies of infrastructure scope, revocation floor, `AdmissionFloor` | section key `BK_infra` (random), wrapped under ARR with `BackupSectionContext` |
| One section per namespace | domain, security domains, policies, lineages, versions (wrapped material), trust keys, namespace escrow (ARR-wrapped NSK), rewrap campaigns | own random section key `BK_ns`, wrapped under ARR with that namespace's context |
| Audit anchor | last `AuditIndex`, and the last sealed `batch_seq` with its `batch_digest` of the K1 stream (events and batches themselves are exported through SEAM-18) | in header |
| Excluded | leases, request dedup, sessions, in-memory caches, any unwrapped key | — |
| Signatures | AuSK ECDSA P-384 (M1); plus ML-DSA-65 (M2) over header ‖ section digests | [ARCH] ML-DSA for recovery records (MVP §10 L728); ECDSA P-384 at M1 [PROPOSED] (OD-KEY-08) |

[PROPOSED] Opening any bundle requires k officer shares of its `recovery_generation`; the live KMS, its SEK alone, S3, TiKV and
the console are not needed. Sections are independently decryptable so one namespace can be restored without
touching another [ARCH] (MVP §14 L1011; COV §9 L228).

**Product reader and writer** [PROPOSED] (S4.14 slice 1, #1619): `nv-stx-kms-core::backup` holds the v1 format,
`assemble_bundle` and `verify_bundle(bytes, ausk_public)`. Verifying needs only the bundle and the pinned AuSK public
key: no share, no ARR, no live KMS. A bundle over 16 MiB (`BUNDLE_MAX`) is refused before parsing. Every refusal is one
of the `RefusalKind` strings (`RefusalKind::as_str`; 16 at #1619): `too-large`, `bad-magic`, `unknown-format-version`,
`truncated`, `header-field`, `section-table`, `layout`, `outside-file`, `section-digest`, `signature-block`,
`trailing-bytes`, `unsupported-signature`, `bad-public-key`, `bad-signature`, `escrow-block`, `escrow-signature`;
#1641 adds `section-open`, `section-layout` and `min-software-below-floor` (19 on main,
`crates/nv-stx-kms-core/src/backup.rs`). The service binary's
local `nv-stx-kms backup verify` (SEAM-17 §3.21.3, SEAM-20 §3.26) is its CLI; the WP-M0-16 feasibility tool is no
longer the only reader.

**Product export** [PROPOSED] (S4.14 slice 2, #1641): `nv-stx-kms backup export --state DIR --out FILE --share-fd N
[--share-fd N ...]` (`nv-stx-kms-core::backup::export::export_bundle`) writes a bundle of the state store in `DIR`.

- **Shares.** Shares come only from inherited descriptors (`backup::export::read_share_fds`). Each descriptor is read
  as it is, straight into a locked arena slot, and is never reopened through `/dev/fd`. Descriptors 0-2, negative
  numbers and repeats are refused before any read. A share never comes from argv, the environment or a path
  (INV-KMS-13, INV-KMS-23). A share-looking argument (64 or more hex digits) or any other flag is a usage error, also
  refused before any read.
- **Trust chain.** ARR is rebuilt from the shares and checked against `arr_commitment` before anything is unwrapped.
  The AuSK the bundle is signed with is the store's own SEK-sealed `AuskRecord` (§3.12 family `0x01`), so there is no
  `--ausk-public` and the trust chain starts at the shares.
- **Manifest and floor.** The manifest is read only from `DIR/unseal/manifest.v1`; there is no family `0x05` copy.
  The header's `min_software` is the maximum of the manifest's, the `AuthorityRecord`'s and Meta's floors, taken with
  `ReleaseFloor::floor_cmp`; floors that cannot be compared refuse with `floor-incomparable`. `verify_bundle` refuses a
  header floor below the escrow manifest's with `min-software-below-floor`. `backup::open_section` (the inverse of
  `seal_section`) refuses with `section-open` and `section-layout`. Layout 1's field sources are the **(decision)**
  rows of `schemas/records/kms/backup-bundle.v1.md`.
- **Output.** The bundle is built in memory, written to an `O_EXCL` 0600 temporary file in `FILE`'s directory,
  fsynced and hard-linked to `FILE`, never replacing an existing file. A refusal writes nothing.
- **Result.** One stdout line: `backup export authority=<hex> backup_id=<hex> recovery_generation=N sections=N
  signer=<hex> rejected_shares=<x,...|none> signatures=ecdsa-p384-sha384 verdict=EXPORTED`, or `backup export
  verdict=REFUSED reason=<kind>` (an `ExportRefusalKind` string, 16 on main). Exit codes are SEAM-20 §3.26's. There is
  no management-API export route.

**Startup refusals** [PROPOSED] (#1641 item 4): product builds of `nv-stx-kms` install no tracing subscriber until the
SEAM-18 `nv-stx-runtime` sink exists (ruling of 6 November 2026). So every startup refusal writes one stderr line
`<who>: <usage|config|internal>: <reason>`, where who is `nv-stx-kms <subcommand>`, or `nv-stx-kms` for an unknown
subcommand, whose word is never echoed (`services/nv-stx-kms/src/main.rs` `refusal_line`). The line sits beside the
refusal's `tracing::` event, and the refusal keeps its exit code (64, 78 or 70). The reason never carries a key or share byte. `backup`
writes its own diagnostics to stderr and its one result line to stdout.

**Destinations** [PROPOSED] (OD-KMS-09): (a) mandatory in M1: export to the operator through `ExportBackup`
(`nv-stxctl keys backup export --out <file>`, a generated verb of the SEAM-17 `keys` group for `GET S/kms/backups/{backup_id}/content`; spelling SEAM-17's), stored by the operator on independent media; (b) optional: push over
the `External` plane to a configured destination that is not this cluster's S3, TiKV or console (SFTP or HTTPS
object endpoint, credentials by protected reference). Retention of bundles: keep every bundle needed to restore a
key version still referenced by retained data or backups.

**Coverage rule** [PROPOSED] (OD-KMS-08): a new key version or namespace domain is `unprotected` until a completed
backup contains it (`backup_coverage`). With `require_backup_before_active = true` (production default), a new
version is committed as `Active` but `WRAP`/`SEAL`/`MAC` leases for it are refused (`KMS_BACKUP_PENDING`) until
coverage exists; the previous version keeps serving writes. The KMS triggers an incremental bundle automatically
(debounced 60 s) when a destination of type (b) is configured.

**Recovery modes** [PROPOSED]:

| Mode | Situation | Procedure | Data-key effect |
|---|---|---|---|
| R1 member replacement | one member lost, quorum alive | remove, join a new card (§3.13) | none; no backup used [ARCH] old card's key never needed (MVP §17 L1202) |
| R2 full restart | all members rebooted with intact state | officer ceremony (U2) on one member, U1 to the rest | none |
| R3 authority rebuild | quorum permanently lost | fresh admitted cards; `RestoreAuthority(bundle)` with kms-admin + security-admin + k officers; `epoch + 1`; stamps and `RevocationSeq` jump (§3.11); ingest the verifier revocation feed; re-apply revocations, retirements and destruction intents recorded in the exported K1 audit tail after the snapshot; report `lost_versions` (versions created after the bundle without coverage) | versions covered by the bundle restored; uncovered versions reported, never silently dropped [PROPOSED], serving [ARCH] retain recoverable old versions while data depends on them (MVP §10 L680) |
| R4 namespace section import | DR into another authority or cluster (SEAM-24 restore staging) | `ImportNamespaceSection` with source officers and the SEAM-24 `restore_id`; domain enters `Restoring` (`Staging`): only the restore-scoped staging leases of §3.8, after target admission; data-path leases only after SEAM-24 promotion completes | per namespace; never overwrites another namespace [ARCH] (MVP §14 L1011; COV §9 L228 for the confidential phase); never revives a destroyed version [PROPOSED] |
| R5 HSM-backed | HSM roots lost or HSM replaced | the vendor's protected backup/HA procedure for HSM objects, plus R3 for KMS policy state | [ARCH] (MVP §10 L680, L736) |

### 3.22 Development profile

| Item | Rule | Tag |
|---|---|---|
| When | a separate `nv-stx-kms` process on the same BF3/BF4 only when a selected test needs keys, with dedicated development keys | [ARCH] (PDE §2 L35; MVP §3 L224, L230) |
| Custody | `kms-custody-colocated-dev`, single-member group, `development_boundary = true` in every report; no HA or separation claim | [ARCH] (MVP §10 L674; §18 L1321) |
| Authority | own `KeyAuthorityId`, trust domain `dev-<id>` (SEAM-13), refuses `prod` identities; a production KMS refuses `dev-*` identities | [ARCH] development key services never release production keys (PDE §3 L64); mechanism [PROPOSED] (OD-KEY-13) |
| Officers | `k = n = 1`; the share is delivered to the PDK session (`pdk-mcp`/`nv-stx-plugin`), stored on the workstation (0600), auto-submitted after each KMS restart through the normal ceremony API; never on the card | [PROPOSED]; keeps [ARCH] "no unseal secret beside the database" (MVP §10 L678) |
| Transport | `kms.local` UDS plus loopback `kms.client` with the real hybrid TLS for interop tests | [ARCH] (MVP §10 L682) |
| Debugging | full core debugging may expose software-held keys; no key-secrecy claim; bundles strip secrets | [ARCH] (MKT L549; DIST §2.1 L57) |
| Mode entry on a production KMS card | refused while the card is a production member: remove the member and zeroize its state first; residual production credentials, service-role grants and KMS leases are withdrawn and fenced before unsigned admission | [ARCH] refuse while production key leases/responsibilities remain (DIST §2.1 L51; ADMIN §9.5 L336); fence leases first (PDE §3 L58; CPD L25) |
| Leaving development mode | the development authority and its state are destroyed; software credentials or keys that debugging could have exposed are rotated; stable logical node identity and revocation floors are preserved; the card needs fresh production admission | [ARCH] (ADMIN §9.5 L344; PDE §3 L68; MKT §11 L529) |
| State location | `/var/lib/nv-stx/dev/kms` on the card's own boot NVMe (path SEAM-19); never on a host-exported disk such as fsp01's `/mnt/kingston1tb`; production key stores and customer datasets are never attached | [ARCH] (PDE §3 L58; MVP §10 L678); [PROPOSED] placement |
| Card failure | the colocated development KMS is lost with its card; no HA claim and never a dedicated production key boundary | [ARCH] (MVP §3 L236) |
| Consensus tests | multi-member consensus behaviour is tested in the off-card engine harness (unit evidence only) or with multiple cards; extra processes on one card are never reported as voters or HA evidence | [ARCH] no fabricated voters by extra processes on one card (MVP §3 L232); no VM substitute for integration (MVP §21 L1564) |

### 3.23 Audit, metrics and status

[ARCH] The KMS records durable audit (MVP §10 L663). Audit key-release decisions, renewals, revocations and
quarantine/recovery events in namespace-private records; store no keys (MVP §16 L1095). KMS/HSM metrics cover
member/quorum and sealed/unsealed state, independent recovery readiness, negotiated PQ profile and authentication
class, rejected downgrades, handshake latency/failures, key-operation latency/queue saturation, cache hit rate,
lease expiry/revocation lag, rotation/rewrap progress and provider availability, with bounded labels and key IDs
only in access-controlled audit; decisions are recorded without keys, PINs, session tickets or KEM shared secrets;
streamed through the reliable path, no PQ operation per 30 Hz frame (MVP §16 L1097).

**K1 stream** (SEAM-18 path K1, kinds `0x0004xxxx`) [PROPOSED details]:

| Rule | Detail |
|---|---|
| Atomicity | audit records are part of the `Entry` that changes state (§3.12); a state change without its audit cannot commit |
| Ordering | `AuditIndex` = order of application = the SEAM-18 `audit_seq` of the single K1 stream of the authority; there is no per-record hash chain, integrity is the SEAM-18 batch chain below |
| Event bytes | each record is one `nvstx.audit.v1` event (SEAM-18 §3.5), stored in family 0x60 as an opaque byte field of `AuditRecord` 0x2260 and never re-encoded, so SEAM-18 digests cover the exact stored bytes (inside the `kms-store-gcm-v1` value) |
| Sealer | the SEAM-18 kernel sealer (`nv-stx-kernel::resources::audit::sealer`, SEAM-18 §3.3, §3.8) runs inside nv-stx-kms on the unsealed leader and closes `AuditBatch` v1 batches over the `AuditIndex` order at the SEAM-18 cadence (256 events, 256 KiB or 200 ms, never later than 1 s after the first event): `batch_seq` contiguous from 1, `first_audit_seq`/`last_audit_seq` and `source_range` = the `AuditIndex` range, `prev_batch_digest` chained, `sealed_by` and `signature` from the sealing member's `svc` leaf (role `kms`) over the SEAM-18 §3.8 `seal_input`, under SEAM-13 §3.19.2 `audit-seal` (0.8; the algorithm and the in-stream certificate archive are as those sections fix them). A leader with no valid `kms` leaf (expired, revoked, not yet issued) seals the batch unsigned, as SEAM-18 §3.8 allows, and never signs with another key: not its `kms`-plane member key, not another member's leaf, not a KMS-held key. The batch commits as a `SealAuditBatch` entry into family 0x62 (the R1 copy); every member recomputes `events_digest` from its own family 0x60 bytes and checks continuity at apply, and a new leader resumes from the last committed `batch_seq` |
| Scope | every record carries `scope = infrastructure \| namespace(tenant, ns)`; the SEAM-18 forwarder splits per namespace |
| Kinds | `kms.key.{created,rotated,revoked,retired,recovered,reinstated,destroy_intent,destroy_cancelled,destroyed}`, `kms.lease.{issued,renewed,released,revoked}`, `kms.release.denied` (key-release denial, MVP §16 L1095; SEAM-18 §3.6, SEAM-15 §3.25), `kms.unwrap.remote`, `kms.dek_batch.issued`, `kms.policy.changed`, `kms.profile.changed`, `kms.downgrade.rejected`, `kms.member.{joined,promoted,removed,quarantined}`, `kms.unseal.{started,share_received,completed,failed,expired}`, `kms.recovery.{test,restore,import}`, `kms.officers.changed`, `kms.backup.{created,exported}`, `kms.provider.{admitted,disabled,unavailable}`, `kms.approval.{requested,decided,executed}`, `kms.admission.floor_ingested`. The full list is contributed as `kms.*` rows of SEAM-18's `schemas/telemetry/audit-kinds.v1.yaml` with codes `0x0004xxxx`, `owner_seam = SEAM-22` and `details_schema` = `schemas/telemetry/kms-audit-details.v1.json` (SEAM-18 §3.6: no per-seam kind file) |
| Details | actor/principal, namespace, purpose, `KeyRef` text form, recipient evidence (node, role, instance, admission ID, SPKI digest), TTL and expiry, `revocation_seq`, negotiated profile and auth class, outcome and status; never key bytes, shares, PINs, tickets or KEM secrets [ARCH] (MVP §16 L1097; ADMIN §9.4 L316) |
| Export | the SEAM-18 kernel forwarder (`nv-stx-kernel::resources::audit::forwarder`; its hosting process is SEAM-18's) reads sealed batches with `ReadAudit` from the R2 cursor and delivers them to the CP-006 R2 sinks; family 0x61 holds the SEAM-18 R2 cursor `(sink, stream) → last durable batch_seq`, advanced (`AckAuditBatch`) only on `AuditAck::Durable` for that exact `batch_digest`; events and batches stay until every required sink acknowledged them and past the local retention window (default 30 days) |
| Reserve | the K1 audit family (events and batches; budget default 4 GiB) follows the SEAM-18 §3.9 tiers: `warn` at ≤ 25 % free (alert, export priority raised); `mutation-floor` at ≤ 10 % free, where new leases, renewals, DEK batches, remote unwraps and admin mutations fail with `UNAVAILABLE` carrying SEAM-18's `TEL_AUDIT_RESERVE_FULL` (kind `resource_exhausted`, retry `after_change`) in the `ErrorStatus` (`KmsAdminResult` carries the same code); `recovery-floor` at ≤ 2 % free, where only recovery (unseal, `RestoreAuthority`), break-glass and reserve relief (`ReadAudit` export, `AckAuditBatch`, retention-approved compaction) are admitted. KMS exemptions, recorded here as SEAM-18 §3.9 requires: revocation (`Revoke`, `IngestAdmissionRevocations`) and lease release always commit, and status reads stay available, at both floors. The tier is computed from the replicated family size at apply, so every member decides alike. A failed quorum commit is `KMS_QUORUM_UNAVAILABLE`, never a reserve code. [ARCH] an explicit behaviour when the audit reserve fills is required, the architecture's example being to reject audited mutations while preserving permitted reads and administrator recovery access (MVP §16 L1195); [PROPOSED] the tiers (SEAM-18 OD-TEL-03), the KMS exemptions and the budget |

**Metrics** are the SEAM-18 `nvstx_kms_*` set (SEAM-18 §3.12): `nvstx_kms_members{state}`, `nvstx_kms_sealed{state}`,
`nvstx_kms_recovery_ready`, `nvstx_kms_pq_profile{profile,auth_class}`, `nvstx_kms_downgrades_rejected_total`,
`nvstx_kms_handshake_duration_seconds`, `nvstx_kms_handshake_failures_total`, `nvstx_kms_op_duration_seconds{op}`,
`nvstx_kms_queue_saturation_ratio`, `nvstx_kms_cache_lookups_total{result}`,
`nvstx_kms_lease_revocation_lag_seconds`, `nvstx_kms_rewrap_progress_ratio`, `nvstx_kms_provider_available{provider}`.
[PROPOSED] additions: `nvstx_kms_commit_duration_seconds`, `nvstx_kms_audit_reserve_ratio`,
`nvstx_kms_backup_coverage_pending` (count of uncovered versions), `nvstx_kms_unseal_ceremony_active`.
Namespace-scoped series follow SEAM-18 namespace-private rules; labels never contain key IDs.

**Status** for the `keys`/`kms` APIs [PROPOSED]:

```rust
pub struct KmsFleetStatus {
    pub authority: KeyAuthorityId, pub epoch: AuthorityEpoch, pub trust_domain: TrustDomain,
    pub custody: ProfileReport,                 // SEAM-02 report: custody property separate from transport
    pub development_boundary: bool,
    pub members: Vec<MemberStatus>,             // id, node, site/rack/server, role, seal state, admitted_until, applied index, software digest
    pub quorum: QuorumStatus,                   // healthy, voters, unsealed voters, leader, term, commit index, placement claim
    pub recovery: RecoveryStatus,               // n, k, generation, last recovery test, last backup, uncovered versions, TPM state
    pub transport: Vec<ProfileReport>,          // per admitted profile: kx class, auth class, conformance IDs, downstream hops
    pub providers: Vec<ProviderStatus>,
    pub leases: LeaseCounts,                    // by purpose and role; never per key ID
    pub revocation_seq: RevocationSeq,
    pub audit: AuditStatus,                     // export lag, reserve ratio
}
```

### 3.24 Defaults and limits

All values [PROPOSED] engineering starting points for M0 measurement, not achieved results [ARCH framing] (MVP §1),
except where tagged.

| Item | Default | Limit |
|---|---|---|
| Members per authority | 3 | 5 [ARCH] (MVP §10 L676); placeholder max 5 (SEAM-11 OD-TOP-10) |
| Officers | n = 5, k = 3 | 2 ≤ k ≤ n ≤ 16 and n ≥ 3 (production); k = n = 1 (development) |
| Unseal ceremony window | 30 min | 2 h |
| Approval expiry | 24 h (op `0x0225`, #1683: fixed in code, `admin::approvals::APPROVAL_EXPIRY_MS`, counted per approval from its entry's trusted-time lower bound; approvals that counted at the commit are frozen, §3.20) | 7 d |
| Destruction cooling period | 7 d | 1-90 d |
| Namespaces per authority | — | 10 000 (placeholder, measured M0/M3) (OD-KMS-22) |
| Security domains per namespace | — | 256 |
| Lineages per (namespace, domain, purpose) | 1 KEK + 1 working-key lineage | — |
| Lease TTLs and revocation classes | SEAM-15 §3.11.3 | [ARCH] defined in M0 qualification (MVP §3 L278) |
| Entry batch | 2 ms group-commit window, ≤ 256 commands, ≤ 1 MiB | — |
| Snapshot | every 10 000 entries or 64 MiB | — |
| Sessions per member | — | 32 768 (SEAM-15 OD-KEY-06 makes sessions per namespace scope) |
| In-flight per session / per member | 64 / 8 192 | 256 / 16 384 |
| `max_feed_staleness` | 120 s (SEAM-13) | 30-600 s |
| Revocation notice push after apply | ≤ 1 s | — |
| K1 audit budget | 4 GiB; SEAM-18 §3.9 tiers: `warn` at 25 % free, `mutation-floor` at 10 % free, `recovery-floor` at 2 % free (§3.23) | — |
| Locked secret memory | 256 MiB (`kms-dedicated`); 64 MiB (`dev-combined-kms`, SEAM-19 preset) | card memlock limit (about 4 GB on fsp01) |
| KEK/working-key cache | 65 536 entries LRU, zeroized on evict | locked budget |
| Request dedup retention | 10 min | — |
| KMS backup auto-push debounce | 60 s | — |

### 3.25 Deployment profiles (D35)

[ARCH] Operator directive D35 adds a second deployment profile, `generic-host`, beside `bluefield`, never as a
replacement (MVP §24 L1766-L1781). The profiles, host classes, "BlueField exists" definition and install-time match
are defined once in SEAM-19 §3.28; this subsection only says how this seam's statements read in each profile.
Nothing here relaxes a `bluefield` rule.

[ARCH] **D35.2 is decided: `generic-host` is a production profile** (operator, 2 November 2026, 11:05; MVP §24
item 2). The table below gives each statement's development reading on a generic host. Its rows that say "pending
D35.2" now read through §3.25.1. The colocated development KMS stays the only development profile.

#### 3.25.1 Generic-host production custody (0.11)

[PROPOSED] (0.11; design note `PLANS/implementation/notes/D35.2-generic-production-identity-design.md`). Every host
control and TPM fact below is **qualify in M0**.

1. **Profile `kms-custody-dedicated-host`.**
   - Three (or five) dedicated generic hosts, one voter each, running only `nv-stx-kms` and its agent.
   - Quorum, the apply-time `decide_lease`, the K1 audit, escrow, ARR k-of-n (OD-KMS-03 D14 terms unchanged),
     recovery and destruction guards are exactly as `kms-custody-dedicated-dpu`.
   - A member is admitted only with a SEAM-13 `Tpm20QuoteV1` device decision (§3.27.1 there), a passing generic
     hardening record and no other nv-stx role on the host (INV-KMS-42).
   - Reports carry `separation = host`, because the host OS is inside the trusted computing base, unlike the DPU
     boundary of `kms-custody-dedicated-dpu`. It is never labelled as card separation (INV-KMS-28). (0.12) The bytes
     are SEAM-15's `KeyTransportReport v2` field 16 and its rule 8 (§3.19 there, 0.13), and the custody profile is
     registered in SEAM-02 §3.12 (0.17).
   - (0.12, D35.2 addendum) The threat model for these members is the addendum's §1
     (`PLANS/implementation/notes/D35.2-addendum-threat-model-credential-custody.md`, T1-T8). On EC2, **AWS is inside
     the trusted computing base** (T3): NitroTPM evidence says "AWS says this instance booted this image", not
     independence from AWS. Host root can read every key in use (T4), and nothing here claims otherwise. Custody
     reports and status surface the trust root of the member's admitting device decision (TPM vendor or AWS), the
     SEAM-13 §3.27.1 field (0.12 there), so T3 is visible to whoever relies on the report.
   - (0.13) **One decision point** [PROPOSED]: `nv-stx-kms-core::authority::admit_member(profile, facts)` admits a
     member to a custody profile from the facts of its current SEAM-13 device decision (deployment profile, evidence
     format, `trust_root`), whether another nv-stx role runs on the node, and its hardening verdict (`Passing`,
     `Failing { item }` or `Absent`, derived by the caller from the SEAM-19 record). It returns the member's
     `MemberCustody { profile, separation, trust_root }`:
     - `kms-custody-dedicated-host`: deployment `generic-host`, evidence `Tpm20QuoteV1` with a trust root, a passing
       verdict, no other role → `separation = host` (INV-KMS-42);
     - `kms-custody-dedicated-dpu`: deployment `bluefield`, evidence `Bf3SpdmRedfishV1`, a passing verdict, no other
       role → `separation = dpu` (INV-KMS-38, §3.3);
     - `kms-custody-colocated-dev`: the node's own separation (`bluefield` → `dpu`, `generic-host` → `host`), a
       development boundary that never satisfies a dedicated profile (INV-KMS-27);
     - `kms-custody-external-hsm`, `kms-custody-tpm-bootstrap`: refused until their own admission rules are written;
     - an evidence format outside its deployment profile is refused first (SEAM-13 INV-ID-52, mirrored).
   - (0.14) **Core names codes, not vendor formats** (SEAM-13 0.25 format table; SEAM-16 INV-EXT-82). Each dedicated
     profile names the SEAM-13 evidence-format codes it admits (`CustodyProfile::evidence_codes`: `dedicated-host` 4,
     `dedicated-dpu` 1), so INV-KMS-42 reads "a current decision in a provider format the custody profile names". The
     Rust names are neutral: `CustodyProfile::HardwareSealedBootstrap` for `kms-custody-tpm-bootstrap`, and
     `NxkKind::SealedBundle` / `SealedBundleContext` for the §3.6 row 0x0601. **The wire values do not change:** the
     profile string `"kms-custody-tpm-bootstrap"` (SEAM-02 §3.12, SEAM-15 §3.19) and the `NXK1` kind 0x0601 with its
     66-byte layout and vectors are registered bytes. The hardware-sealed bootstrap mechanism itself is a custody
     provider's (CP-022) when `CustodyProvider` lands; no mechanism exists in core today.
   - (0.13) **Reports are held to the admission:** `authority::check_report(report, admitted)` refuses a
     `KeyTransportReport` that names another custody profile or carries another separation than the member was
     admitted with (INV-KMS-28, INV-KMS-42). SEAM-15 rule 8 lets `colocated-dev` carry either separation; only this
     check ties it to the node.
   - (0.13) The inputs' sources arrive later and are not invented here: the evidence facts from the SEAM-13 decision
     codec, and the verdict from the SEAM-19 records (§3.25 for cards; the generic record of SEAM-19 0.20). Until the
     generic record exists, nothing outside tests produces a passing verdict for a generic host, so no generic
     production member can be admitted.
2. **Generic hardening record** (a SEAM-19 record; its fields are proposed to the SEAM-19 owner, who accepted them in
   principle on #337 and will define the record in SEAM-19 0.20).
   - **Shape:** the generic twin of SEAM-19 §3.25's card hardening record. It has the same item shape (`id`, `state`
     ∈ AdministratorAttested | Observed | NotApplicable | Unknown, `evidence_ref`, `claim_class` ∈
     AdministratorAuthorized | RuntimeObserved, never HardwareMeasured), keyed by `host_class` instead of
     `card_class`. The SEAM-19 owner prefers the same host-journal record 0x8090 with a profile discriminator (a
     `payload_version` bump); that is SEAM-19 0.20's choice.
   - **Rows.** These host rows replace the BlueField-only ones (restricted host mode and IOMMU/DMA, BMC/RShim debug
     access), each qualify-in-M0 and tested both ways:
     - `dedicated-host`: no other nv-stx role on the host;
     - `core-dumps-off` (consistent with SEAM-19 INV-DEP-46, production `LimitCORE=0` for key-holding roles);
     - `swap-off-or-encrypted`;
     - `mlockall-budget`, which also serves SEAM-15 OD-KEY-23. `mlockall` locks the whole process, so the KMS
       preset's `memlock_bytes` is the process's resident bound, not only the secret arena; it goes through the
       SEAM-19 §3.8 preset fit and is a preset input for SEAM-19 0.20;
     - `no-remote-shell-agent`;
     - on EC2: `ec2-imdsv2-hop1` and, optionally, `ec2-dedicated-tenancy`. These are EC2 facts that become rows of
       SEAM-19 §3.28.4's EC2 mapping in 0.20.
   - **Unchanged:** §3.25's generic rows still apply (signed update policy, shell access policy, clock control, disk
     format tools, key destruction path).
3. **State placement (OD-KMS-29, recommended default):** for the **production** `kms-custody-dedicated-host`
   profile only. The development KMS state stays where SEAM-19 §3.28.4 places it: `/var/lib/nv-stx/dev/kms` on the
   EBS root on EC2, the D28 (a) analogue.
   - Production KMS state lives on the host's own local NVMe, never on a network or host-exported disk.
   - The state directory is never a data pool, never shares a pool filesystem (SEAM-19 INV-DEP-60), and never sits
     beside its unseal secret (INV-DEP-35).
   - On EC2 that is instance store. Its loss on stop or terminate is a **member replacement**: rebuild from the
     quorum, and from KMS backups for a whole-group loss (INV-KMS-12, INV-KMS-24). It is never data loss.
   - Qualification shows one member stopped and replaced while the quorum keeps serving.
4. **U3 TPM-assisted unseal** (§3.14) becomes available on `generic-host` under `kms-custody-tpm-bootstrap`, after
   the same qualification and the same check against the three OD-KMS-03 ARR terms. It is never the only copy
   (INV-KMS-11).
5. **External custody:** CP-022 adapters stay the only HSM path. A cloud KMS or cloud HSM as an external custody
   provider is OD-KMS-28 (default: not in v1). Roots never leave custody (INV-KMS-03).
6. **Evidence class:** generic-host evidence (CT-KMS-44, CT-KMS-45 and EC2 runs, which need operator approval for
   spend) never counts as dedicated-card, host-isolation, BlueField or card-HA evidence, and the reverse.

| Statement in this seam | `bluefield` | `generic-host` |
|---|---|---|
| Header, §1 and §2: the key authority "on dedicated BF3/BF4 cards" | As written | No dedicated-card authority. Only the colocated development KMS runs [ARCH] (MVP §24 L1776) |
| §3.2 dedicated enterprise KMS on qualified BF3/BF4 cards, custody `kms-custody-dedicated-dpu`, and its external-HSM and TPM-bootstrap modifiers | As written | Not offered. Generic production custody is pending D35.2 (SEAM-13 OD-ID-26) |
| §3.2 colocated development, `kms-custody-colocated-dev` | As written | The only KMS profile on a generic host: a single-member group, `development_boundary = true` in every report, never a production label (INV-KMS-26, INV-KMS-27 unchanged) [ARCH] (MVP §24 L1776) |
| §3.2 colocated production (weaker), `kms-custody-colocated-production` | Reserved and rejected | Reserved and rejected, unchanged |
| §3.3 KMS card admission: hardening record, restricted host-isolation mode, IOMMU/DMA, BMC/RShim controls, SPDM evidence; INV-KMS-38 | As written | No generic host becomes a production member: it has no hardening record and no production device admission (SEAM-13 §3.27). INV-KMS-38 binds unchanged |
| §3.14 U3 TPM-assisted unseal | As written | Pending D35.2 (SEAM-13 OD-ID-26) |
| §3.22 development KMS "on the same BF3/BF4" | As written | On the same node, as a separate `nv-stx-kms` process, only when a selected test needs keys. Every other §3.22 row applies, reading "card" as "node" [ARCH] (MVP §24 L1776) |
| §3.22 state location `/var/lib/nv-stx/dev/kms` "on the card's own boot NVMe" | As written | The same SEAM-19 path on the node's own storage, placed per SEAM-19 §3.28; never on a network or host-exported disk [PROPOSED] |
| §3.24 locked secret memory for `kms-dedicated` | As written | Not applicable. The development KMS budget comes from the generic host's preset (SEAM-19 OD-DEP-32) |
| §9 stage rows, the fsp01 table, and the real-card and multi-card CT-KMS rows (dedicated cards, host isolation, quorum) | As written | Card rows are unchanged, and BlueField `NOT_AVAILABLE` rows stay open (D35.5). Generic-host results are generic-host evidence only: never dedicated-card, separation, HA or BlueField evidence [ARCH] (MVP §24 L1777, L1779) |

**Status** [ARCH] (MVP §24 L1780): a `generic-host` node is not deployable, and records no generic-host evidence,
until SEAM-19 §3.28's item-2 rules exist.

## 4 Invariants

| ID | Invariant | Tag | Test |
|---|---|---|---|
| INV-KMS-01 | A deployment with no configured key consumer runs no `nv-stx-kms`; enrollment, admission, TLS, metadata, audit and raw I/O work without it and status never reports it unhealthy (value `not_used` [PROPOSED]) | [ARCH] (MVP §3 L218; §10 L663; §15 L1027; §18 L1342; MKT L760) | CT-KMS-01 |
| INV-KMS-02 | Object bytes never traverse the KMS; it has no Fabric/ClientRdma binding and registers no memory on the storage fabric | [ARCH] (MVP §10 L663, L682) | CT-KMS-02 |
| INV-KMS-03 | Roots (NRK, NSK, ARR, SEK, KEKs, signing private keys) never leave the KMS custody boundary and are never leased to lb/storage; HSM roots never leave the HSM | [ARCH] (MVP §3 L276; §10 L643; CONF §5.7 L274) | CT-KMS-03 |
| INV-KMS-04 | Every namespace has independently generated NSK, NRK, NRSK, KEKs and working keys; no key in the operational hierarchy (NSK, NRK, NRSK, KEK, working key) wraps material of more than one namespace; no key is derived from another namespace's key, from ARR/SEK or from content. The authority recovery root's escrow of every NSK is outside this invariant; it is settled by OD-KMS-03 (closed, D14) on three terms (ARR only restores the KMS itself, never decrypts customer data and needs k-of-n officers to use), stated in INV-KMS-41 | [ARCH] (MVP §6 L419; §10 L637, L667); [PROPOSED] operational/escrow split, settled by OD-KMS-03 (closed, operator decision, 31 October 2026 (D14)) | CT-KMS-04 |
| INV-KMS-05 | Every lease, renewal, DEK batch and remote unwrap is granted only by a committed log entry whose apply-time decision passed every check of §3.10; a minority or stale leader cannot grant or renew | [ARCH] (MVP §3 L269, L276; §10 L676); [PROPOSED] apply-time mechanism | CT-KMS-06, CT-KMS-20 |
| INV-KMS-06 | A revocation committed at log index i denies every grant whose entry has index > i; revocation is never rolled back by a minority, a restart or a restore | [ARCH] (MVP §3 L278; §18 L1321) | CT-KMS-07, CT-KMS-21, CT-KMS-33 |
| INV-KMS-07 | Key-version changes, authorization/revocation generations and destruction intent are acknowledged only after quorum commit | [ARCH] (MVP §10 L676) | CT-KMS-08 |
| INV-KMS-08 | Each grant's K1 audit record commits in the same entry as the grant; no material is released for an uncommitted or unaudited decision | [ARCH] durable audit (MVP §10 L663); [PROPOSED] same-entry rule | CT-KMS-09 |
| INV-KMS-09 | A KMS member exchanges no consensus, snapshot or unseal traffic with a peer before peer admission (current `kms` admission, committed membership, same authority/epoch/trust domain) | [ARCH] (MVP §3 L269; §10 L680) | CT-KMS-10 |
| INV-KMS-10 | Unseal material (ARR, SEK) moves between members only inside `UNSEAL_TRANSFER` over the admitted hybrid TLS channel | [ARCH] (MVP §10 L680) | CT-KMS-10 |
| INV-KMS-11 | No automatic unseal secret is stored on the KMS card beside the store; the TPM bundle (optional) is never the only recovery copy | [ARCH] (MVP §10 L678) | CT-KMS-11 |
| INV-KMS-12 | KMS state is recoverable from a bundle plus k officer shares on fresh cards without S3, TiKV/PD, the console, the original card or the live SEK | [ARCH] (MVP §10 L678, L680; §18 L1321) | CT-KMS-12 |
| INV-KMS-13 | Recovery shares and secrets never appear in CLI arguments, logs, traces, audit, metrics, console responses or bundles; they are held only in locked memory for the ceremony window | [ARCH] (MVP §10 L678; §16 L1097) | CT-KMS-13 |
| INV-KMS-14 | Unsealing needs k distinct enrolled officers (or an admitted unsealed peer, or the qualified TPM path); no single principal can unseal a production authority | [ARCH] approval quorum (MVP §10 L678); [PROPOSED] thresholds | CT-KMS-14 |
| INV-KMS-15 | A KMS member and its KMS-to-client sessions accept only TLS 1.3 with the admitted group and suite; negotiated values are verified before any application frame; 0-RTT is never accepted | [ARCH] (MVP §10 L714, L722, L730; §12 L868) | CT-KMS-15 |
| INV-KMS-16 | No retry, failover, member change or provider outage weakens a namespace's required profile; an HSM outage never triggers classical negotiation, software root export or indefinite caching | [ARCH] (MVP §10 L730, L740) | CT-KMS-16 |
| INV-KMS-17 | Custody providers run only inside nv-stx-kms, hold per-namespace credentials/sessions/handles/caches, check namespace and purpose on every operation and completion, and cannot create release policy | [ARCH] (MVP §4 L290; §10 L667, L732; §20 L1501) | CT-KMS-17 |
| INV-KMS-18 | HSM roots and native PQ private keys are generated in the HSM with verified non-extractable attributes; HSM key bytes never enter a log entry | [ARCH] (MVP §10 L680, L736) | CT-KMS-18 |
| INV-KMS-19 | A key version referenced by retained, held or backup-pinned data is never destroyed: destruction requires a kernel `KeyRetentionClearance`, no backup dependency, no live lease, approvals and the cooling period, re-checked at completion | [ARCH] (MVP §6 L464; §10 L680; §18 L1302, L1319); [PROPOSED] guard list | CT-KMS-19 |
| INV-KMS-20 | Rotation never orphans retained data: old versions stay `DecryptOnly` (or recoverable from `Retired`) while protected references need them | [ARCH] (MVP §18 L1319; §10 L680) | CT-KMS-22 |
| INV-KMS-21 | Billing, licensing or console state never causes a key revocation, destruction or domain suspension | [ARCH] (ADMIN §7 L239; MKT L669; MVP §15 L1067) | CT-KMS-23 |
| INV-KMS-22 | Storage/platform administrators cannot perform key administration, and a key administrator cannot perform storage administration; a requester never approves its own request | [ARCH] (MVP §10 L667; §18 L1321; §3 L274) | CT-KMS-24 |
| INV-KMS-23 | No management or admin response contains secret key bytes, shares or an unrestricted HSM handle; list/get return metadata only | [ARCH] (MVP §15 L1075; ADMIN §4 L150; COV §9 L223) | CT-KMS-13 |
| INV-KMS-24 | A replacement member is a new `KmsMemberId` admitted afresh; copied state confers no authority; data-key recovery never needs the old card's private key | [ARCH] (MVP §17 L1202; ADMIN §9.4 L319) | CT-KMS-25 |
| INV-KMS-25 | One physical card supplies at most one voter; extra processes on one card never count as members or HA evidence | [ARCH] (MVP §10 L676; §3 L232) | CT-KMS-26 |
| INV-KMS-26 | A production authority refuses `dev-*` identities and `node_mode = development`; a development authority never holds production keys | [ARCH] (PDE §3 L64; ADMIN §9.5 L336) | CT-KMS-27 |
| INV-KMS-27 | The colocated development profile is always reported as a development boundary and never satisfies dedicated-card separation | [ARCH] (MVP §10 L674, L736; §18 L1321) | CT-KMS-27 |
| INV-KMS-28 | Transport class, authentication class, custody, algorithm conformance and hardware-evidence algorithms are reported as separate properties; `hybrid-kms` is never reported as PQ-authenticated | [ARCH] (MVP §10 L726-L728; §3 L280; §21 L1580) | CT-KMS-28 |
| INV-KMS-29 | A member refuses to unseal on unknown store formats, on a binary below `min_software`, or on a store older than committed peer state | [ARCH] (MVP §4 L333; §18 L1321) | CT-KMS-29 |
| INV-KMS-30 | Key IDs never appear as metric labels; keys, shares, PINs, tickets and KEM secrets never appear in any telemetry | [ARCH] (MVP §16 L1097) | CT-KMS-13 |
| INV-KMS-31 | Every secret in KMS memory lives in the locked, non-dumpable arena, is bounded, and is zeroized on evict, seal, removal, process exit and before slot reuse (key state held inside the crypto library: SEAM-15 OD-KEY-23, open) | [ARCH] (MVP §10 L643, L738; CONF §5.4 L225) | CT-KMS-30 |
| INV-KMS-32 | A restored authority has a higher epoch; its stamps and revocation sequence dominate every value issued before the loss | [PROPOSED] serving [ARCH] (MVP §18 L1321) | CT-KMS-33 |
| INV-KMS-33 | A namespace-scoped restore or import never changes another namespace's domain, keys or leases and never revives a destroyed version | [ARCH] for other namespaces (MVP §14 L1011; MVP §18 L1297; COV §9 L228); [PROPOSED] no revival of destroyed versions | CT-KMS-34 |
| INV-KMS-34 | Unknown required features, struct codes, schema versions, profiles or purposes are rejected before any key is issued | [ARCH] (MVP §4 L333; §18 L1325) | CT-KMS-35 |
| INV-KMS-35 | PQ handshakes and signatures occur only at connection, lease, policy and recovery boundaries, never per chunk or telemetry frame | [ARCH] (MVP §10 L740; §16 L1097) | CT-KMS-36 |
| INV-KMS-36 | Under the default profile, the persisted state plus SEK cannot open any namespace root without NSK, which exists only in memory of unsealed members, in ARR-wrapped escrow and (TPM profile) in the TPM bundle | [PROPOSED]; settled by OD-KMS-03 (closed, operator decision, 31 October 2026 (D14); ARR terms in INV-KMS-41) | CT-KMS-37 |
| INV-KMS-37 | Leases for writes under a version without backup coverage are refused when `require_backup_before_active` is set | [PROPOSED] (OD-KMS-08) | CT-KMS-38 |
| INV-KMS-38 | A KMS card is admitted as a production member only with a passing hardening record and a current verifier admission | [ARCH] (MVP §10 L665; §3 L269) | CT-KMS-39 |
| INV-KMS-39 | No lease, key, credential or capability is issued to a recipient before its admission succeeds; an admission result is honoured only on a session whose client certificate SPKI it names, never as a transferable bearer decryption key; existing leases stay bounded by their deadline after an admission failure | [ARCH] (MVP §3 L276; §18 L1323; ADMIN §1.1 L46) | CT-KMS-41 |
| INV-KMS-40 | Custody-provider credentials (PINs, client keys, API tokens) exist only as protected secret references and are never returned by any API, log, audit record, bundle or log entry | [ARCH] (COV §2 L64; MVP §16 L1097); [PROPOSED] application to CP-022 | CT-KMS-42 |
| INV-KMS-41 | ARR is used only to restore the KMS itself: it wraps and unwraps only escrow records (SEK, NSK, canary; `EscrowContext` 0x0101) and KMS backup section keys (`BackupSectionContext` 0x0501), at genesis, officer-set change, KMS backup export, unseal (U1-U3), the recovery test, authority restore (R3) and namespace section import (R4). It never wraps or unwraps an NRK, NRSK, KEK, working key or pool DEK; no ARR operation releases ARR, an NSK or any key below it outside the memory of unsealed admitted members, and keys reach clients only through §3.10 lease decisions. After a full seal ARR returns only by reconstruction from k distinct enrolled officer shares (production `k ≥ 2`, `n ≥ 3`); U1 peer unseal only moves an ARR already in use between admitted members (INV-KMS-10). The optional U3 TPM path, which opens a member-held copy without officers, is checked against this rule before `kms-custody-tpm-bootstrap` is offered | Operator decision, 31 October 2026 (D14), closing OD-KMS-03 (an interpretation of MVP §10 L667, L678; MVP text unchanged); [ARCH] approval quorum (MVP §10 L678); [PROPOSED] context list, mechanism and the U3 check | CT-KMS-43, CT-KMS-14, CT-KMS-37 |
| INV-KMS-42 | A `kms-custody-dedicated-host` member is admitted only with a current SEAM-13 `Tpm20QuoteV1` device decision ((0.14) a current decision in a provider format the custody profile names: SEAM-13 table code 4), a passing generic hardening record and no other nv-stx role on the host; its reports carry `separation = host` and never a card-separation label | [ARCH] D35.2 (MVP §24 item 2) + [PROPOSED] profile and record (0.11) | CT-KMS-44 |

## 5 Versioning and compatibility

| Item | Rule | Tag |
|---|---|---|
| Seam version | `SEAM_VERSION` in `nv-stx-kms-core` and `ADMIN_SEAM_VERSION` in `nv-stx-kms-proto::admin`; both bump with this document | [PROPOSED] (brief §4) |
| Store format | `Meta/store_format u16 = 1`; every record is a DM-CBE struct with code and schema version; an unknown struct code or newer schema version ⇒ refuse to unseal; additive optional fields only in minor schema versions | [ARCH] unknown ⇒ reject (MVP §4 L333, L339); [PROPOSED] rules |
| Format upgrade | a new store format is written only after every member advertises it in `PEER_HELLO.store_format`; the upgrade is a committed `SetAuthorityPolicy` step; downgrade after the switch is refused | [PROPOSED] |
| Rolling KMS upgrade | members upgrade one at a time (drain: transfer leadership, seal, restart, U1); mixed versions accept the current and previous minor of `nvkms/1`, `nvkms-peer/1` and `KmsAdmin`; mixed versions never negotiate a weaker transport profile | [ARCH] no weaker profile (MVP §10 L730); rolling upgrades at M3 (MVP §21 L1573) |
| Release floor | `min_software` rises with each admitted release; an older binary refuses to unseal | [ARCH] reject old-image rollback (MVP §18 L1321) |
| Consensus library | the selected library and its on-disk format are pinned (SEAM-01); changing the library is a store-format migration through backup/restore (R3) | [ARCH] maintained implementation (MVP §10 L676); [PROPOSED] migration path |
| Escrow scheme | `shamir-gf256-v1`; a new scheme is added as a new recovery generation; old generations stay readable while referenced by retained bundles | [PROPOSED] |
| Signature migration | M1 ECDSA P-384 only; M2 adds ML-DSA-65; records carry both while the migration profile requires both; verifiers require all signatures the profile names | [ARCH] ML-DSA-65 and the dual-signature rule (MVP §10 L715); ML-DSA records at M2 (MVP §21 L1572); ECDSA P-384 at M1 [PROPOSED] (SEAM-15 OD-KEY-08) |
| Registries | ID kinds, families, struct codes, `NXK1` kinds, admin op codes, `KMS_*` codes, audit kinds are append-only; retired entries are marked "Retired", never reused | [PROPOSED] (brief §3) |
| Confidential layer | reserved: namespace-scoped officer sets (customer-held recovery authority), confidential custody placements, `SEALED_TO_RECIPIENT` material (SEAM-15); baseline builds reject them | [ARCH] extension points (MVP §10 L704; CONF §5.4 L216-L227) |

## 6 Failure semantics

The KMS answers `nvkms/1` with SEAM-15 `KeyStatus` codes and `KmsAdmin`/internal paths with `KMS_*` codes in SEAM-20
domain `0x16` (`schemas/errors/kms.v1.toml`). Mappings are [PROPOSED]; behaviour cites [ARCH] where it applies.

| Code | SEAM-20 kind | Retry | Wire `KeyStatus` (clients) | Meaning / behaviour | Tag |
|---|---|---|---|---|---|
| `KMS_SEALED` | `dependency_unavailable` | `backoff` | `KEY_UNAVAILABLE` | Member sealed or unsealing | [PROPOSED] (seeded in SEAM-20 §3.6) |
| `KMS_PROVISIONING` | `not_ready` | `backoff` | `KEY_UNAVAILABLE` | Genesis incomplete (no recovery test or backup yet) | [PROPOSED] |
| `KMS_QUORUM_UNAVAILABLE` | `quorum_unavailable` | `backoff` | `UNAVAILABLE` | No quorum, or the quorum commit of an entry (with its audit) failed; minority cannot extend leases | [ARCH] (MVP §10 L676; COV §3 L91) |
| `KMS_NOT_LEADER` | `stale_generation` | `refresh` | `NOT_AUTHORITATIVE` | Follow `leader_hint` with the same profile | [ARCH] (MVP §10 L676, L730) |
| `KMS_HSM_UNAVAILABLE` | `dependency_unavailable` | `backoff` | `KEY_UNAVAILABLE` | Provider down; no classical fallback | [ARCH] (MVP §10 L740) |
| `KMS_PROVIDER_INSUFFICIENT` | `unsupported_feature` | `after_change` | `PROFILE_UNSUPPORTED` | Capability enumeration failed | [ARCH] (MVP §10 L732) |
| `KMS_PROFILE_DOWNGRADE` | `permission_denied` | `no` | `TRANSPORT_PROFILE_MISMATCH` | Negotiated profile below requirement | [ARCH] (MVP §10 L730) |
| `KMS_AUDIT_UNAVAILABLE` (Retired) | — | — | — | Retired before first use (31 Oct 2026): a full K1 reserve raises SEAM-18's `TEL_AUDIT_RESERVE_FULL` (SEAM-18 OD-TEL-17, SEAM-20 §3.6: the only audit-reserve code) and a failed commit is `KMS_QUORUM_UNAVAILABLE`; never registered or reused | [PROPOSED] |
| `TEL_AUDIT_RESERVE_FULL` (SEAM-18 code, listed for completeness) | `resource_exhausted` | `after_change` | `UNAVAILABLE` | K1 audit family at the SEAM-18 §3.9 `mutation-floor` or `recovery-floor` (§3.23); revocation and lease release still commit | [ARCH] explicit behaviour required (MVP §16 L1195); [PROPOSED] tiers (SEAM-18 OD-TEL-03) |
| `KMS_APPROVAL_REQUIRED`, `KMS_APPROVAL_SELF` | `precondition_required` / `permission_denied` | `after_change` / `no` | — | Approvals missing or self-approval attempted | [ARCH] (MVP §3 L274; §10 L667) |
| `KMS_RETENTION_BLOCKED` | `retention_protected` | `no` | — | No clearance, retained data depends, strict profile | [ARCH] (MVP §18 L1302) |
| `KMS_BACKUP_DEPENDENCY` | `state_conflict` | `after_change` | — | Retained backups depend on the version | [ARCH] (MVP §10 L667, L680) |
| `KMS_LIVE_LEASES` | `state_conflict` | `backoff` | — | Leases possibly live | [PROPOSED] |
| `KMS_BACKUP_PENDING` | `not_ready` | `backoff` | `KEY_UNAVAILABLE` (write ops only) | Version not yet covered by a backup | [PROPOSED] |
| `KMS_STATE_CONFLICT` | `state_conflict` | `no` | — | Illegal version/domain transition | [PROPOSED] |
| `KMS_REASON_REJECTED` | `invalid_argument` | `no` | — | Billing/licensing reason for a destructive or revoking action | [ARCH] (ADMIN §7 L239) |
| `KMS_MEMBER_NOT_ADMITTED` | `fenced` | `no` | — | Peer or joining card lacks current admission/membership | [ARCH] (MVP §3 L269) |
| `KMS_CARD_NOT_HARDENED` | `precondition_required` | `after_change` | — | Hardening record failed | [ARCH] (MVP §10 L665) |
| `KMS_SHARE_INVALID` | `validation_failed` | `no` | — | Share not from an enrolled officer, wrong index, or commitment mismatch attributed to it | [PROPOSED] |
| `KMS_CEREMONY_EXPIRED` | `deadline_exceeded` | `after_change` | — | Window elapsed; shares zeroized | [PROPOSED] |
| `KMS_ROLLBACK_DETECTED` | `fenced` | `no` | — | Older epoch/term/index or binary below floor; member quarantined | [ARCH] (MVP §18 L1321) |
| `KMS_STATE_FORMAT_UNKNOWN` | `unsupported_feature` | `no` | — | Unknown struct/schema/store format | [ARCH] (MVP §4 L333) |
| `KMS_STATE_CORRUPT` | `integrity_failure` | `reselect` | `UNAVAILABLE` | AEAD/commitment/signature failure in store or bundle; member quarantined, recover by R1/R3 | [PROPOSED] |
| `KMS_DEV_MODE_CONFLICT` | `fenced` | `no` | `DEVELOPMENT_MODE_CONFLICT` | Development identity at a production authority or the reverse | [ARCH] (PDE §3 L64) |

| Situation | Behaviour | Tag |
|---|---|---|
| Leader crash between commit and response | Client retries the same `request_id`; any leader returns the committed lease (§3.10) | [PROPOSED] |
| Leader crash before commit | No grant exists; the client retries; no material was released | [PROPOSED] |
| Member crash | Secrets vanish with the process; on restart the member is Sealed and uses U1 or U2 | [ARCH] rebooted nodes hold no keys (MVP §10 L645) applied to the KMS |
| Quorum loss | No grants or renewals; issued leases expire on their client deadline; status distinguishes "no quorum" from "provider unavailable", "lost device" and "external dependency unavailable" | [ARCH] (MVP §10 L676; COV §3 L91) |
| Partition | Minority side answers `NOT_AUTHORITATIVE`/`UNAVAILABLE`; on heal, a deposed leader's uncommitted proposals are discarded | [ARCH] (MVP §18 L1321) |
| Verifier unavailable | Existing admissions are honoured until expiry; after `max_feed_staleness` no new grants | [ARCH] timeout never extends leases (MVP §3 L278); SEAM-13 |
| Provider (HSM) outage | Affected namespaces fail closed for new operations; other namespaces and software-custody domains continue | [ARCH] (MVP §10 L663, L740) |
| Store corruption on one member | Quarantine; remove and re-join (R1); never repair by copying another member's files | [PROPOSED] |
| Ceremony interrupted | Shares zeroized; officers resubmit; nothing is persisted | [PROPOSED] |
| Destruction interrupted | Intent is committed; completion re-runs guards; a provider destroy failure leaves `DestroyPending` and retries with backoff | [PROPOSED] |
| Restore with lost versions | `lost_versions` reported and alerted; never silently treated as destroyed | [PROPOSED], serving [ARCH] retain recoverable old versions (MVP §10 L680) |
| Failure injection | KMS partition, stale leader, full restart, rack loss, card replacement, HSM loss, revocation during operations | [ARCH] (MVP §18 L1266, L1319, L1321) |

## 7 Security and isolation

| Topic | Rule | Tag |
|---|---|---|
| Declared boundary | Dedicated card hardware/OS/firmware/admins/BMC authority inside; lb/storage, tenants, host OS, storage admins outside; trusted-OS compromise can expose software keys | [ARCH] (MVP §10 L665) |
| Namespace isolation | Independent roots, scoped identities/handles, cache entries, audit records and recovery material; validation on every pooled operation | [ARCH] (MVP §10 L667) |
| No cross-namespace root | No key in the operational hierarchy covers two namespaces; ARR is an unseal authority secret that never wraps a KEK or working key and never leaves the memory of unsealed members except as officer shares (and, TPM profile only, the member's TPM-sealed bundle); its escrow of every NSK is settled by OD-KMS-03 (closed, D14) on three terms: it can only restore the KMS itself, can never decrypt customer data (never wraps or unwraps a KEK or working key, never releases an NSK or derived key outside unsealed members) and needs k-of-n officers to use (INV-KMS-41) | [ARCH] (MVP §10 L667); [PROPOSED] reading, settled by OD-KMS-03 (closed, operator decision, 31 October 2026 (D14); an interpretation, MVP text unchanged) |
| Media protection | SEK protects store media only, like shared database media encryption, and never becomes a customer wrapping key | [ARCH] analogue (MVP §6 L389) |
| What never leaves | Roots, KEKs, ARR, SEK, NSK, signing private keys, officer shares, HSM handles | [ARCH] (MVP §3 L276; §10 L643; §15 L1075) |
| Separation of duties | Key admins separate from storage/platform admins; verifier separate from custody; no self-approval; officers separate from the requester of a destructive op | [ARCH] (MVP §10 L667; §3 L169, L274; §18 L1321) |
| Tenant code | No tenant native library in nv-stx-kms; plugin workers have no route to KMS listeners | [ARCH] (MVP §4 L302; MKT §5 L173) |
| Separate authorities | Marketplace signing roots, license authority and customer KMS roots are separate; signed offline entitlement bundles keep licensing authority separate from KMS/signing authorities; the KMS issues no identity; verifier roots are a fourth independent root (SEAM-13) | [ARCH] (MKT §13 L669; COV §5 L140; MVP §10 L663) |
| Plugin framework | Creates no second key authority; plugin invocations never carry root KMS credentials | [ARCH] (MKT §3 L125; MKT §9 L392) |
| Card hardening | Restricted host mode, IOMMU/DMA, management separation, signed boot/update, controlled debug/RShim/BMC before admission | [ARCH] (MVP §10 L665) |
| DOCA crypto | Not used by the KMS in M1 [PROPOSED] (SEAM-10 OD-FFI-12); acceleration would not establish non-exportable custody, and DOCA AES-GCM availability (GA in the 3.4 table, alpha in its guide; the fsp01 card runs DOCA 3.5.0098, D26) is not promised until resolved for the chosen release; Arm software crypto is the qualified KMS implementation | [ARCH] (MVP §10 L690, L696) |
| NVIDIA services | No NVIDIA service (including DOCA Vault) replaces nv-stx-kms; nv-stx supplies KMS policy, namespace lifecycle, protocol, persistence and recovery | [ARCH] (MVP §10 L686, L700) |
| PKA | Classical only; Rust PQC qualified on Arm without PKA | [ARCH] (MVP §10 L691; NVI L99) |
| FIPS | No FIPS 140 certification claim or gate; a crate `fips` feature changes no boundary claim | [ARCH] (MVP §10 L663, L724; §23 L1682) |
| Software custody honesty | Dedicated software provider claims no hardware non-exportability against the trusted OS; a simulator proves no HSM custody | [ARCH] (MVP §10 L736; §18 L1319) |
| Development | Full debug exposes software keys; development authorities are separate trust domains | [ARCH] (MKT L549; PDE §3 L64) |
| Confidential layer | A provider-administered ordinary BF KMS does not satisfy the confidential profile; the baseline never receives confidential keys; the future layer may share physical infrastructure but never keys, caches or recovery state with ordinary namespaces | [ARCH] (CONF §5.4 L221; CONF §1.2 L50; MVP §4 L347) |
| Time | Lease validity never depends on wall time; audit uses SEAM-06 trusted time (fsp01's clock is more than a year behind after reboot); recorded instants are SEAM-06 `UnixMillis` + `TimeQuality`, comparisons use a `QualifiedNow` interval on the side that denies or shortens, never the side that extends | [ARCH] timeout never extends (MVP §3 L278); [PROPOSED] time source and types |

## 8 Performance and resource budgets

| Item | Statement | Tag |
|---|---|---|
| Off the warm path | Reused connections, bounded intermediate leases, staggered renewal and worker caches keep KMS latency off warm object I/O | [ARCH] (MVP §10 L682) |
| No per-chunk KMS work | Release per admitted worker/key lease, not per chunk; pool mode unwraps per record only on cold reads within a qualified budget | [ARCH] (CONF §5.4 L223; MVP §10 L641) |
| Measurements | Key preparation, cold start, cold-read and warm-cache throughput on BF3 and BF4; handshake storms, key operations and whole-stack memory under 64-node renewal pressure | [ARCH] (MVP §10 L643, L740; §18 L1319) |
| Bounded resources | HSM queues, in-flight requests, secret memory, lease prefetch and reconnect rates bounded | [ARCH] (MVP §10 L740) |
| Lease decision throughput | ≥ 2 000 committed decisions/s per authority, p99 commit ≤ 25 ms with three members in one rack (acceptance criteria to measure) | [PROPOSED] |
| Renewal load | SEAM-15 estimate ≈ 30 renewals/s steady per authority (64 nodes × 200 leases / ~420 s); full-restart storm bounded by client handshake buckets (≈ 130 handshakes/s) | [PROPOSED] (SEAM-15 §8) |
| Session memory risk | Per-namespace sessions (OD-KEY-06) to the leader could reach tens of thousands; measure rustls per-session memory on A78AE and revisit OD-KEY-06 with evidence | [PROPOSED] |
| Secret memory | Per namespace about 20 keys × 64 B; 10 000 namespaces ≈ 13 MB; 256 MiB locked arena on dedicated cards | [PROPOSED] |
| Dedicated card fit | Only KMS, its store and required platform/management services (agent, optionally verifier) | [ARCH] (MVP §3 L228, L274) |
| Development fit | `dev-combined-kms` preset: 512 MiB memory, 64 MiB locked (SEAM-19), counted in the whole-stack budget with resident OVS/kubelet/DMS on fsp01 | [ARCH] whole-stack budget includes development KMS (MVP §3 L234) |
| Idle | Event-driven; no polling loops; sealed members idle except consensus heartbeats | [ARCH] (MVP §3 L187) |

## 9 Stage applicability

| Stage | Frozen | Built | Qualified / evidence | Tag |
|---|---|---|---|---|
| M0 | This document at 1.0: key classes, `NXK1` contexts, store families/struct codes, record schemas, seal state machine, escrow scheme, `nvkms-peer/1` frame, `KmsAdmin` envelope and op codes, `KMS_*` codes, audit kinds, bundle v1; consensus/storage library selected (OD-KMS-02); OD-KMS-01..09 decided | `nv-stx-kms-core` skeleton with codecs and golden fixtures, plus the feasibility example `crates/nv-stx-kms-core/examples/kms-feasibility` (WP-M0-16) as the single-member prototype: genesis, seal/unseal with officer shares, lease decision at apply, backup export, wipe and restore, run on fsp01 in the colocated development profile only; `services/nv-stx-kms` is DEV-3 (WP-D3-14) (operator decision, 31 October 2026 (D17)) | "dedicated BF3/BF4 `nv-stx-kms` trust-boundary, state/unseal, AWS Rust PQ and device-evidence/verifier feasibility"; "exact Arm64 crypto/provider compatibility", "KMS host-isolation and independent recovery evidence", "hybrid-key negotiation evidence"; optional HSM adapter feasibility (MVP §21 L1570); consensus/state and unseal mechanism selected; AWS Rust crypto/provider releases, required KMS authentication/confidentiality profile, hybrid wire version, permitted intermediate export, trust/bootstrap and protected key-backup procedure pinned (MVP §23 L1682); lease/failure deadlines defined (MVP §3 L278). **Honesty:** the single fsp01 BF3 supplies only the BF3 crypto/PQ-compatibility and single-card state/unseal/recovery rehearsal parts; "KMS host-isolation evidence" needs a dedicated card configured in the qualified restricted/host-isolation mode, and every BF4 item needs a BF4, so those M0 exit items stay open until that hardware exists | [ARCH] evidence list; [PROPOSED] frozen contents and the 1.0 freeze; built contents per operator decision, 31 October 2026 (D17) |
| DEV-0 | — | No KMS deployed; raw CP-014/CP-019/CP-021 slices; agent never reports the absent data-KMS unhealthy (`not_used`) | CT-KMS-01 on the physical card (fsp01: development-labelled, its data disk is host-exported NVMe-oF) | [ARCH] initial raw/no-data-KMS storage (PDE §7 L151; MVP §21 L1560) |
| DEV-1 | — | PDK can deploy the colocated development KMS through the console channel when a test selects it; development share held by the PDK session; named faults `kms.down`, `kms.seal`, `kms.revoke`, `kms.partition-local`; KMS spans in causal traces without key material | CT-KMS-13 canary scans of logs/traces/bundles | [ARCH] (MVP §21 L1561; PDE §2 L35) |
| DEV-2 | — | CP-007/CP-008 with no KMS dependency (raw buckets [PROPOSED]) | CT-KMS-01 rerun | [ARCH] (MVP §21 L1562; PDE §7 L147) |
| DEV-3 | minor additions only | Full single-member authority at M1 scope in `services/nv-stx-kms` (WP-D3-14; D17): CP-022 software provider, domains, policies, lineages, rotation/revocation/retire/destroy with SEAM-06 clearance, pool mode logic, admin ops over SCC, approvals, officer ceremony (k = n = 1 and a 2-of-3 test set), recovery test, bundle export/verify/restore on the same card; three-member consensus exercised only in the off-card engine harness (unit evidence, never integration or HA evidence) | CT-KMS-02..09, -11, -13..15, -17, -19, -21..24, -27..31, -35..38, -40..43 on one card, labelled single-card development evidence | [ARCH] optional transform/KMS packages at their M1/M2 gates; unavailable capabilities need suitable actual hardware (PDE §7 L148; MVP §21 L1563, L1564) |
| DEV-4 | — | Three dedicated KMS cards (BF3 or BF4) with hardening, verifier admission, peer admission, U1/U2, partitions, stale leader, full restart, rack loss, card replacement, R3 restore on fresh cards. **Not available in the current lab** (one shared BF3, no BF4, no independent failure domains): this row is blocked until cards are procured | CT-KMS-10, -12, -16 (non-HSM part), -20, -25, -26, -32..34, -39 multi-card | [ARCH] (MVP §21 L1564; MVP §18 L1321; PDE §7 L149) |
| M1 | minor bumps only | Independently managed nv-stx-kms; dedicated KMS production topology on the BF3/BF4 SKU(s) selected at M0, with cold-start, cold-read and warm-cache measurements on both BF3 and BF4 (MVP §10 L740); `hybrid-kms`; software custody; scoped leases; independent recovery; full `keys` admin surface; no-data-KMS configuration | "enforced hybrid negotiation, key-isolation/outage/rotation/restore ... tests" (MVP §21 L1571); "selected `nv-stx-kms`/Rust `hybrid-kms` integration with independent recovery" (MVP §21 L1580); eight-combination matrix (MVP §18 L1342); isolation before customer data (MVP §18 L1364) | [ARCH] |
| M2 | adds ML-DSA-65 record signatures, `pqc-authenticated-kms@1` server path, `pkcs11` provider, TPM bootstrap if selected, namespace section import | PQ authentication in both directions on dedicated DPUs; native HSM PQ adapter when selected; R4 with SEAM-24 PITR | "dedicated KMS boundary/recovery and both-direction PQ-authentication interoperability with no downgrade; real HSM custody only for an advertised HSM profile" (MVP §21 L1572); MVP §18 test 22 conformance and malformed-input tests (L1319) | [ARCH] |
| M3 | — | Five-member profile [PROPOSED timing], rolling KMS upgrades, 64-node renewal pressure, published runbooks | Measured key operations and whole-stack memory under 64-node renewal pressure (MVP §18 L1319); rolling upgrades and supported compatibility manifest (MVP §21 L1573) | [ARCH] evidence; [PROPOSED] five-member timing |
| C-phase | `KmsAdmin` and escrow schemas frozen at handoff | Customer-held namespace officer sets, confidential KMS placements | Customer-controlled bootstrap and recovery (CONF §5.4 L227; §5.7 L278); C1-C8 is the next phase, C0 exploration may run alongside M0, no confidential-runtime requirement on the baseline (MKT §16 L735); a confidential package with an unapproved model/runtime/config/recipient/path gets no key grant (MKT §17 L754) | [ARCH] |

**What the single fsp01 BF3 (B3220, 16 × A78AE, 32 GB, DOCA 3.5.0098, Ubuntu 24.04.4, glibc 2.39 since 1 November 2026 (D26), Secure Boot on) can
and cannot prove**

| Provable on fsp01 (label as single-card development evidence) | Needs more hardware or a dedicated card |
|---|---|
| `aws-lc-rs`/`rustls` server with only `X25519MLKEM768` and `TLS_AES_256_GCM_SHA384`, negotiated-group verification, 0-RTT refusal, no tickets; ML-KEM-768/ML-DSA-65 vectors and ECDSA P-384 on the card's Arm64 cores: BF3 part of "exact Arm64 crypto/provider compatibility" and "hybrid-key negotiation evidence". **Measured on fsp01 (single-card development evidence, pinned `aws-lc-rs` 1.18.2):** CT-KMS-40 real-card half Pass, 6 November 2026 (`evidence/runs/m0-kms-ct40-pq-conformance-1/`: the six `nv-stx-kms-core` `ct_kms_40_*` tests, cross-built at 695894f93, pass on the card: ML-KEM-768 decapsulation including implicit rejection, key checks before use and malformed encodings; ML-DSA-65 keygen from the ACVP seed, sigver rejections and context binding, malformed encodings); the known answers for SHA-256, HMAC-SHA-256, AES-256-GCM, ML-KEM-768, ML-DSA-65 and ECDSA P-256 pass with AES, PMULL, SHA-2 and CRC detected at run time and SHA-3 absent (`evidence/runs/m0-kms-ct40-crypto-probe-kat-1/`, 6 November 2026, Pass). On one A78AE core (`evidence/runs/m0-crypto-bench-1/`, 6 November 2026, Pass; medians): ML-KEM-768 encapsulate 27.9 µs and decapsulate 32.6 µs, ML-DSA-65 verify 99.2 µs, ECDSA P-384 verify 405.9 µs, X25519 agree 52.2 µs, and a full in-memory `kms-mtls-v1` handshake, both sides, 1.85 ms (INV-KMS-35 puts this cost at connection, lease, policy and recovery boundaries only). The server profile's group, suite and refusals are measured in SEAM-15 §9's fsp01 table (CT-KEY-35, CT-KEY-05, CT-KEY-06); CT-KMS-15's downgrade audit record has no card run yet (no product KMS) | The same on BF4 (no BF4 available) (MVP §10 L740; §21 L1570) |
| Colocated development profile: single-member authority, independent local key state, real protocol, `development_boundary = true` (MVP §3 L230) | Dedicated KMS trust boundary and "KMS host-isolation evidence": fsp01 is a shared lab card that also runs kubelet, OVS, DMS and XLIO/VMA and would host lb/storage; its restricted/host-isolation, IOMMU/DMA and BMC/RShim settings were not probed and must not be changed without the operator's go; the boundary cannot be claimed (MVP §3 L228; §10 L665) |
| Genesis, officer ceremony (2-of-3 with three test officers), recovery test, peer-less restart unseal, `min_software` refusal, store-format refusal, apply-time lease decisions, revocation before/after ordering, destruction guards with SEAM-06 clearance, audit atomicity and reserve | Quorum behaviour: partitions, stale leader, minority refusal, rack loss, one-voter-per-card placement (MVP §10 L676; §18 L1321) |
| Bundle export, wipe of the KMS state directory, restore with officer shares on the same card with a new member ID and no card-bound secret (no TPM used): a rehearsal of "without the original card" | True fresh-card rebuild and replacement-card restore on separate hardware (MVP §10 L680; §17 L1202) |
| Locked arena against the memlock limit (about 4 GB), `MADV_DONTDUMP` check by induced core dump, canary scans; no hugepages needed. **Measured (CT-KMS-30 dump half, Pass, 9 November 2026; `evidence/runs/ct-kms-30-fsp01-20261109/`, `kms-feasibility canary-hold` at 0dd52f21a, colocated with other processes):** one core dump taken through a temporary `kernel.core_pattern` (original value recorded and restored, no system copy left) contained the 32-byte heap canary (the falsification half) and not the canary held in a locked `MADV_DONTDUMP` `SecretArena` slot. **Measured (CT-KMS-30 memlock and zeroization halves, Pass, 10 November 2026; `evidence/runs/s0-19-card-cell-20261110-ct-kms-30/`, `kms-feasibility memlock-check` and `zeroize-check`, build `defb8f5e7`, unprivileged `ubuntu`; window record `evidence/runs/s0-19-card-cell-20261110/`):** memlock: the card's `RLIMIT_MEMLOCK` is 4 193 083 392 B (soft = hard); the 64 MiB `dev-combined-kms` preset arena was wholly locked (65 536 kB locked, flags `lo dd`); with the process's own soft limit lowered to 8 KiB (8192 B), a larger arena was refused with `LockFailed` and left 0 mappings, and a 1-page arena within it locked. Zeroization: read from a spawned child's `/proc/<pid>/mem` (no dump written), the arena canaries were present before and gone after evict, seal and removal, the arena mapping was gone at removal, and the heap control canary was found at every phase. Not measured: zeroization at process exit and before slot reuse, and any of this in the product nv-stx-kms (none exists) | 64-node renewal pressure and handshake storms (M3); session-count memory at scale |
| Monotonic lease handling with the card clock more than a year behind (set the clock from the host for certificate validity, test skew separately) | External HSM custody (needs a qualified Arm64 HSM client); TPM bootstrap (TPM presence on this card not probed; qualify) |
| KMS state on the card-owned boot NVMe (or optionally the unused 38.8 GB eMMC to rehearse "independent DPU-local storage", development only); never on `/mnt/kingston1tb`, the host's NVMe exported over NVMe-oF, which is neither DPU-owned (MVP §1 L48) nor independent DPU-local storage (MVP §10 L678) | Production independence of the state device from other roles |
| Thermal note: card idles 84-91 °C; KMS benchmarks carry a `card-guard` heartbeat timeout and pull back only on a throttle signal, a `throttled` run is excluded from the statistics (operator decision, 1 November 2026 (D25)); numbers are development-only, and the resident kubelet/OVS/DMS/XLIO footprint (about 2 GB idle) is counted in the whole-stack budget (MVP §3 L234) | BF4 KMS qualification; dedicated BF3 KMS production qualification (MVP §19 L1408); formal qualification of the combined development profile, which needs real DPU-accessible XFS (MVP §3 L224; §1 L48) |

## 10 Conformance tests

Every denial test pairs with a permitted case on the same fixture, and every expiry/revocation test with a valid
lease [ARCH] (MVP §18 L1291).

| ID | What | Level |
|---|---|---|
| CT-KMS-01 | No key consumer: no `nv-stx-kms` unit; enrollment, admission, TLS, metadata, audit, management and raw I/O pass; status `not_used` (MVP §18 test 34) | real-card |
| CT-KMS-02 | KMS process has no Fabric/ClientRdma binding and no RDMA registrations; KMS traffic does not scale with payload bytes | real-card |
| CT-KMS-03 | Admin, status, audit, metrics and bundles scanned for canary root/KEK/ARR/SEK bytes: none; lb/storage process memory dumps contain no NRK/KEK canaries | real-card |
| CT-KMS-04 | Two tenants × two namespaces with identical names: distinct NSK/NRK/KEK/working keys (commitments differ); revoking or destroying in one leaves the other unchanged | unit, real-card |
| CT-KMS-05 | Flip each field of every `NXK1` context and of `WrapContext v1` for pool DEKs: unwrap fails; golden vectors for `kms-kwp-ctx-v1` and `kms-store-gcm-v1` | unit, golden-fixture |
| CT-KMS-06 | `decide_lease` table tests for every row of §3.10 (paired grant/deny) and determinism across members (same log ⇒ same decisions) | unit |
| CT-KMS-07 | Revocation at index i; proposals at i-1 and i+1: earlier granted, later denied; notices pushed within 1 s | unit, real-card |
| CT-KMS-08 | Kill the leader after propose, before commit: no acknowledgment and no grant; after commit: acknowledgment survives | unit (engine harness), real-card |
| CT-KMS-09 | Every committed grant has its K1 record in the same entry; sealed `AuditBatch` v1 batches verify under SEAM-18 §3.8 (`events_digest` over the stored event bytes, `prev_batch_digest` continuity, contiguous `AuditIndex`, signature) and the R2 cursor advances only on `AuditAck::Durable`; drive the K1 family to each SEAM-18 §3.9 tier: at `mutation-floor` leases and admin mutations fail `UNAVAILABLE`/`TEL_AUDIT_RESERVE_FULL`, at `recovery-floor` only recovery, break-glass and export are admitted, revocation still commits and status reads continue at both; a failed quorum commit reports `KMS_QUORUM_UNAVAILABLE` | unit, real-card |
| CT-KMS-10 | Peer without current admission, removed member ID, other epoch or dev trust domain: no consensus/snapshot/unseal frames exchanged | multi-card (single-card smoke with a dev peer process, not HA evidence) |
| CT-KMS-11 | No unseal secret on the card: filesystem scan of the KMS card after shutdown finds only wrapped material; TPM profile keeps officer escrow | real-card |
| CT-KMS-12 | Destroy all members' state; rebuild on fresh cards from a bundle with k shares; no S3, TiKV, console or original card reachable | multi-card |
| CT-KMS-13 | Shares supplied by argument rejected; shares from fd never appear in logs, traces, audit, metrics, bundles, core dumps or console responses | real-card |
| CT-KMS-14 | k-1 officers cannot unseal; k succeed; duplicate officer submission ignored; a wrong share is attributed to its officer | unit, real-card |
| CT-KMS-15 | Client offering only classical groups, another suite, or early data: refused before any application frame; downgrade audited | real-card |
| CT-KMS-16 | Leader failover to a member configured with a weaker profile, HSM outage: no weaker negotiation, no software root export, fail closed | multi-card; HSM at M2 |
| CT-KMS-17 | Provider called with a foreign-namespace `KeyRef` or completion for another namespace: rejected before and after the provider call | unit |
| CT-KMS-18 | HSM root generated with wrong attributes rejected; log entries contain only handle references | HSM (M2) |
| CT-KMS-19 | Destruction attempts without clearance, with backup dependency, with live leases, with too few approvals, under strict retention, with billing reason: all refused; full guard set passes after cooling period | real-card |
| CT-KMS-20 | Partition: minority refuses grants; resumed stale leader cannot commit; clients reject its stamps | multi-card |
| CT-KMS-21 | Verifier revokes a client admission: KMS ingests the feed, denies new grants immediately, pushes notices; feed staler than 120 s blocks new grants | real-card |
| CT-KMS-22 | Rotate with Object Lock-retained data: old version `DecryptOnly`, readable; retire blocked until rewrap campaign or approval; recover from `Retired` | real-card |
| CT-KMS-23 | Billing suspension/license expiry/console loss: no revocation, destruction or suspension of key domains; leases renew | real-card |
| CT-KMS-24 | Storage admin attempts key ops and key admin attempts storage ops: rejected; self-approval rejected | real-card |
| CT-KMS-25 | Replace a KMS card: new member ID, fresh admission, old identity rejected, data keys intact without the old card | multi-card |
| CT-KMS-26 | Placement: three cards in three racks ⇒ rack-level claim; two racks ⇒ server-level label; two processes on one card refused as two voters | unit, multi-card |
| CT-KMS-27 | Production KMS refuses `dev-*` identities and development node mode; development KMS reports `development_boundary = true` | real-card |
| CT-KMS-28 | Status and `keys` API report kx class, auth class, custody, conformance IDs and device-evidence algorithms separately; `hybrid-kms` shows `auth_class = classical` | real-card |
| CT-KMS-29 | Older binary, unknown struct code, older store image: member refuses to unseal and quarantines | unit, real-card |
| CT-KMS-30 | Secret arena: pages locked and excluded from dumps; zeroized after evict, seal and removal | real-card |
| CT-KMS-31 | Lease clock independence: card wall clock skewed by more than a year; lease bookkeeping and client deadlines unaffected; audit times from trusted time | real-card |
| CT-KMS-32 | Full restart of all three members: officer ceremony on one member, peer unseal to the others, service resumes, issued leases expired on schedule | multi-card |
| CT-KMS-33 | Restore from an older bundle: epoch + 1, stamps and revocation sequence dominate, clients resync, post-bundle revocations re-applied from the audit tail, uncovered versions reported | multi-card |
| CT-KMS-34 | Namespace section import into another authority: other namespaces unchanged; destroyed versions not revived; while `Staging`, only `backup-wrap` `UNWRAP` and `metadata-value` `OPEN` for the admitted target storage identity and the domain's `restore_id` are granted (paired with a refused data-path `WRAP` and a refused unadmitted recipient); no lease while `Promoting`; data-path leases after promotion completes | multi-card (M2) |
| CT-KMS-35 | Unknown required feature bit, admin op, purpose, profile or struct version: rejected before any key is issued | golden-fixture |
| CT-KMS-36 | No PQ handshake or signature per chunk or telemetry frame: count handshakes during a sustained encrypted workload | real-card |
| CT-KMS-37 | Copy of the state store plus SEK (test hook) cannot open any NRK without the namespace escrow and ARR | unit |
| CT-KMS-38 | New version without backup coverage: write leases refused with `require_backup_before_active`; allowed after export | real-card |
| CT-KMS-39 | Card with a failing hardening record or missing admission cannot become a production member | real-card (record logic), multi-card (dedicated cards) |
| CT-KMS-40 | ML-KEM-768/ML-DSA-65 conformance vectors and malformed signature/key encodings, decapsulation failure handling on each admitted BF3/BF4 profile | unit, real-card (MVP §18 test 22) |
| CT-KMS-41 | Admission result replayed on a session with a different client certificate: `DENIED_ADMISSION`; recipient with no admission gets no lease or key; after the verifier revokes an admission, existing leases expire on their deadline and no renewal succeeds; paired with a valid admitted recipient | unit, real-card |
| CT-KMS-42 | Admit a provider with canary PIN/token values; scan API responses, logs, audit, metrics, bundles and state-store entries: canaries absent; metadata-only inspect shows the reference only | unit, real-card |
| CT-KMS-43 | ARR restore-only and k-of-n (INV-KMS-41, D14): wrapping or unwrapping under ARR with a `SealContext`, `KekWrapContext`, `WorkingKeyWrapContext` or pool-DEK `WrapContext v1` is refused, paired with a permitted SEK/NSK escrow and backup-section round trip; no `KmsAdmin` op, `nvkms/1` method, status, audit record, metric or bundle carries ARR, an NSK or a key unwrapped with them (canary scan), paired with a permitted metadata-only status read; with k-1 officer shares no unseal, recovery test, `RestoreAuthority` or `ImportNamespaceSection` succeeds and with k it does; a production genesis or officer-set change with `k < 2` or `n < 3` is refused, paired with `k = n = 1` accepted only under `kms-custody-colocated-dev` | unit, golden-fixture, real-card |
| CT-KMS-44 | Generic-host member admission (INV-KMS-42). **PRESERVE:** a host with a current `Tpm20QuoteV1` decision, a passing hardening record and no other role joins as a voter and reports `separation = host`. **DENY:** no TPM decision, a failing hardening control (each tested), another nv-stx role on the host, or a card-separation label are each refused. (0.13) **The unit part runs** (`crates/nv-stx-kms-core/tests/ct_kms_44_member_custody.rs`, `authority::admit_member` and `check_report`): PRESERVE dedicated-host with each trust root → `host`, dedicated-dpu → `dpu`, colocated-dev on each deployment → its node's separation, and each member's own report; DENY, one field each: no trust root, a failing and an absent verdict, another role, BF3, `DevelopmentNone` and cross-profile evidence for dedicated-host, TPM, BF4, `DevelopmentNone` and cross-profile evidence for dedicated-dpu, the uncovered profiles, a report naming another custody profile, and a development report with the other separation. The generic-host part (a real record and a real decision) stays owed | unit + generic-host |
| CT-KMS-45 | Generic-host state and unseal (§3.25.1 items 3-4): one member's local state lost (instance stop) is replaced from the quorum while the group keeps serving; U3 on a generic host is never the only copy and still needs k-of-n where the ARR terms require it | generic-host (EC2 spend needs operator approval) |
| CT-KMS-46 | (0.12) A `LeaseProposal` whose `SessionFacts.transport` is a `KeyTransportReport v2` (`kms-custody-dedicated-host`, `separation = Host`) decodes and re-encodes byte-exactly (`v-p-transport-v2-host` from the independent `tools/fixture-ref/lease_cbe_ref.py`); every v1-embedding `LeaseProposal` and `LeaseRecord` golden stays byte-identical; the unknown report-version probe (`x-p-transport-schema`, now version 3) is refused as `Invalid(session.transport)` | unit, golden-fixture |

## 11 Related seams

| Seam | Relationship | Shared types/rules |
|---|---|---|
| SEAM-01 WS | Crate placement and confinement of `nv-stx-kms-core`, CP-022, `cryptoki`, consensus library; `secret_memory` unsafe module; home of `rustcrypto-pqc`; nv-stx-agent links `nv-stx-kms-proto` (module `admin`) for the SCC relay, nv-stxctl links neither KMS crate (§3.6 binary rows there); the CP-022 → `nv-stx-kms-core` edge, module `custody` only, through `layers.toml` `[kms-providers]` (§3.3 there) | INV-WS-19; OD-KMS-19; CT-WS-37 |
| SEAM-02 DM | ID kinds `0x0070-0x0076` (recorded in §3.2 there, OD-DM-20); custody/transport `ProfileRef`s including the reserved, rejected `kms-custody-colocated-production` (§3.12 there); `RecoveryGeneration` (§3.8 there; `AuthorityEpoch`, `SekGeneration`, `RevocationSeq`, `AuditIndex` are KMS-private scalars); struct codes `0x22xx` (§3.16a there); DM-CBE/1; `NamespaceSecurityProfile.key_profiles`; `KeyPolicyGeneration` (§3.8 there, distinct from the namespace `PolicyGeneration`); `ClaimClass` declared in `nv-stx-types`; base `ServiceRole` mapped to `KmsClientRole` | OD-KMS-18 (closed), OD-DM-20 |
| SEAM-03 MD | `encryption_hierarchy_ref` = `KeyHierarchyId`; KMS state never in TiKV | INV-KMS-12 |
| SEAM-04 PF | KMS state never on CP-014 pools; WRAPPED_DEK bytes produced by pool mode | §3.6 |
| SEAM-06 LK | `KeyRetentionClearance`, strict retention profile, trusted time for audit; `UnixMillis`, `TimeQuality` and `QualifiedNow` for every KMS timestamp | §3.20, §3.4 |
| SEAM-11 TOP | `VoterGroupKind::KmsMembers` placement, site/rack/server/power at join, KMS cards not counted against 64 storage nodes | OD-TOP-19, OD-KMS-21 |
| SEAM-12 NET | `kms.client` 7460 (`nvkms/1` only), `kms.peer` 7461, `kms.local`, `tls.kms`, management separation on KMS cards, no KMS administration listener (`KmsAdmin` via `agent.mgmt` and the SCC, §3.14 there), External plane for HSM and backup push | OD-NET-10, OD-KMS-01, OD-KMS-14, INV-NET-36 |
| SEAM-13 ID | `kms`-plane certificates for `kms.peer`; each member's `svc` leaf (role `kms`) used only as a `verifier.api` client (SEAM-12 E-19; SEAM-13 §3.20) and (0.8) the K1 `audit-seal` signer (SEAM-13 §3.19.2, INV-ID-51); the `authz-assertion` signer check on every `KmsAdminAssertion` (SEAM-13 §3.19.1, INV-ID-49); admission decisions (`not_after_ms` → `SessionFacts.admission_expires`), revocation feed, `ReportPeerEvidence`, trust domains, security-admin bootstrap, `ClaimClass` semantics (the KMS's `MemberClaim<T>` is not SEAM-13's `Claim`); verifier journal may reuse the selected consensus library | OD-ID-03, OD-KMS-02, OD-AUZ-27 |
| SEAM-14 AUZ | Roles (`namespace.key-admin`, proposed `system.kms-admin` and node-scope `node.kms-officer`); the `KmsAdminAssertion` type (SEAM-14 §3.20.1: audience `kms:<authority_id>`, bound to the op digest, signed by the minter's `svc` leaf); `PrincipalContext` semantics (type SEAM-02) | OD-KMS-15, OD-AUZ-27 |
| SEAM-15 KEY | Wire format, `KeyStatus`, `KeyRef`, `WrapContext v1`, `AuthorityStamp`, lease fields, `KmsClientRole` (`KeyPolicyRecord.allowed_roles`); this seam implements the §3.13 obligations; `UNAVAILABLE` carries `TEL_AUDIT_RESERVE_FULL` for a full K1 reserve and `KMS_QUORUM_UNAVAILABLE` for a failed commit; `kms.release.denied` (§3.25 there); the agent is never a `nvkms/1` client | OD-KEY-01, OD-KEY-06, OD-KEY-10, OD-KEY-19, OD-KMS-07 |
| SEAM-16 EXT | CP-022 hosted statically in nv-stx-kms (`nv-stx.kms-adapter.v1`) | §3.17 |
| SEAM-17 MGT | Route registry for `S/kms/*`, `S/key-providers`, `N/keys`, `N/key-policies` (§3.21.3 there, path-segment actions); SCC `KmsAdmin` and `Readiness` (§3.21.1 there); `/v1/recovery` (§3.19 there); the `keys` CLI group with the hand-written `keys unseal-share submit` and `keys officer receive-share` (§3.24.2 there); secret input flags | OD-MGT-08, OD-KMS-01 |
| SEAM-18 TEL | K1 path; `kms.*` rows (codes `0x0004xxxx`, `owner_seam = SEAM-22`) of `audit-kinds.v1.yaml`; exact `nvstx.audit.v1` event bytes; kernel `resources::audit` sealer and forwarder, `AuditBatch` v1 and the R2 cursor; §3.9 reserve tiers and `TEL_AUDIT_RESERVE_FULL` with the KMS exemptions recorded in §3.23; `nvstx_kms_*` metrics; trace context; (0.8) K1 batches signed under SEAM-18 §3.8 by the leader's `kms` leaf | §3.23, OD-TEL-03, OD-TEL-17, OD-TEL-22 |
| SEAM-19 DEP | `kms-card` and `dev-combined-kms` profiles, unit `nv-stx-kms.service`, uid `nvstx-kms`, `/var/lib/nv-stx/kms`, presets, hardening record, startup order | OD-KMS-14 |
| SEAM-20 ERR | Domain `0x16` `KMS_*` codes and kinds; `KMS_AUDIT_UNAVAILABLE` retired before first use, the audit-reserve code is SEAM-18's `TEL_AUDIT_RESERVE_FULL` (§3.6 there) | §6 |
| SEAM-21 ADM | Per-namespace KMS rate limits and backpressure (`RATE_LIMITED` → `SlowDown`) | §3.9 |
| SEAM-23 CON | Distribution of KMS releases, KMS card registration; never relays shares | §3.14 |
| SEAM-24 BAK | Data-backup key dependencies (guard 3 has no operator override; a dependency ends only by SEAM-24 thinning, §3.12.1 there), restore staging (restore-scoped `backup-wrap` `UNWRAP` and `metadata-value` `OPEN` in a `Restoring` domain, §3.14.3 there), promotion moves of the key domain (§3.14.4 there), namespace section import, KMS backups as the independent key recovery path | §3.8, §3.20, §3.21 |
| SEAM-25 BIL | Billing never revokes keys or suspends key domains | INV-KMS-21 |
| SEAM-26 NVP | Platform ownership on KMS cards (BMC, firmware), `RuntimePolicyAdvisor`/`SecuritySignalSource` may only deny | §3.10 row 11 |

## 12 Open decisions

| ID | Question | Options | Recommended default | Decide by |
|---|---|---|---|---|
| OD-KMS-01 | Where do `KmsAdmin` types live and how do cluster key routes (CP-023 on another card) reach the KMS? COV §2 L46 lists KMS administration as management API without saying who serves it; SEAM-17 OD-MGT-08 proposes member-local routes via the SCC | (a) `nv-stx-kms-proto::admin` module; local via SCC, remote via `kms.client` ALPN `nvkms-admin/1` from nv-stx-agent; (b) a separate `nv-stx-kms-admin-proto` crate; (c) remote via the KMS card's agent only (agent-to-agent relay) | **Resolved (31 October 2026 cross-seam audit) to the SCC-only path:** types stay in the `nv-stx-kms-proto::admin` module; every `KmsAdmin` request reaches nv-stx-kms only through the KMS card's `agent.mgmt` and the local SCC (the transport of (c)); `kms.client` carries `nvkms/1` only and there is no `nvkms-admin/1`. Reasons: SEAM-12 §3.14, INV-NET-36 and CT-NET-45 (nv-stx-kms binds no administration listener); SEAM-17 §3.21.3 (OD-MGT-08) and SEAM-15 OD-KEY-19 (the agent is never on `kms.client`); admin traffic on the Control-plane key listener would undercut KMS-card management-network separation (MVP §10 L665). No new HTTP authority is created and the KMS still verifies AUZ assertions itself (§3.19) | closed |
| OD-KMS-02 | Consensus/state library (MVP §10 L676 leaves the choice to M0) | (a) `raft-rs` with `raft-engine` (the Raft libraries the TiKV project maintains); (b) `openraft` with an embedded KV such as `redb`; (c) another maintained library | Interim (M0 freeze, 6 November 2026): (a) if its aarch64 build, snapshot API, initial-term control (OD-KMS-07), campaign control (OD-KMS-16) and memory fit qualify on BF3 in M0; the shared lineage with TiKV is a convenience only, since TiKV/PD on BF3/BF4 is itself an M0 qualification item and nothing here assumes it has passed; otherwise (b). Library APIs and on-disk formats: qualify in M0. Also offered to SEAM-13 for the verifier journal | M0 |
| OD-KMS-03 | Does an authority recovery root (ARR) that unwraps every NSK escrow conflict with "no tenant-wide or cluster-wide root that unwraps every namespace" (MVP §10 L667), given that L678 allows "operator-held recovery material or another explicitly independent unseal authority"? | (a) ARR as the unseal authority, never part of the operational hierarchy (this draft); (b) per-namespace share sets (each NSK split separately to officers; impractical at thousands of namespaces); (c) per-namespace NSK Shamir shares, each sealed to one officer's public key (HPKE, OD-KMS-04), so no single secret unwraps every namespace although k officers together still can | **Closed 31 October 2026 (architecture-owner ruling, operator decision D14)**: (a) ARR as the unseal authority on these terms - it can only restore the KMS itself, can never decrypt customer data (never wraps or unwraps a KEK or working key, never releases NSK or derived keys outside unsealed members), and needs several officers (k-of-n) to use; interpretation, MVP text unchanged (MVP §10 L667, L678). INV-KMS-41 states the terms and CT-KMS-43 tests them; the honest statement stays that k officers acting together can restore every namespace's key state into an unsealed KMS (§3.5). Option (c) is not selected; (b) remains the confidential-phase form with customer-held shares. Still with the operator [PROPOSED]: the optional U3 TPM-assisted path opens a member-held ARR copy at restart without officers, so it is checked against the k-of-n term before `kms-custody-tpm-bootstrap` is offered (M2, if selected). Before closure the default was (a) only if the architecture owner confirmed this reading of L667 and L678, otherwise (c) | M0 (architecture owner); closed 31 October 2026 (D14) |
| OD-KMS-04 | Escrow and share format | (a) direct Shamir shares held by officers offline; (b) shares sealed to officer public keys with HPKE (RFC 9180, classical KEM); (c) shares sealed with an ML-KEM HPKE variant once a reviewed specification is final (MVP §10 L718) | Interim (M0 freeze, 6 November 2026): (a) for M1 with a reviewed GF(256) implementation and test vectors; revisit (c) at M2 | M0 (M2 for PQ escrow) |
| OD-KMS-05 | Automatic peer unseal on member restart | (a) allowed for admitted members in committed membership; (b) always require officers | Interim (M0 freeze, 6 November 2026): (a) by default with policy switch `peer_unseal = false` for stricter sites | M0 |
| OD-KMS-06 | Commit every lease issuance/renewal through quorum (with audit) versus leader-local decisions under a leader lease with asynchronous audit | (a) quorum commit per decision with group commit; (b) leader lease + async audit | Interim (M0 freeze, 6 November 2026): (a): it gives the "current quorum-authorized decision" and durable audit by construction; measure throughput in M0 | M0 |
| OD-KMS-07 | How a restored authority dominates stamps clients saw before the loss | (a) epoch in the high 24 bits of `AuthorityStamp.term`; (b) add an `epoch` field to SEAM-15 `AuthorityStamp` | Interim (M0 freeze, 6 November 2026): (a): no wire change; confirm the selected library accepts an initial term | M0 (with SEAM-15) |
| OD-KMS-08 | Backup-before-use for new key versions/domains | (a) `require_backup_before_active` on in production; (b) off with a status warning | Interim (M0 freeze, 6 November 2026): (a) with automatic incremental push when a destination is configured | M0 |
| OD-KMS-09 | KMS backup destinations | (a) operator export only; (b) plus push to an independent SFTP/HTTPS destination; (c) another nv-stx cluster's S3 | Interim (M0 freeze, 6 November 2026): (a) mandatory and (b) optional for M1; (c) only if that cluster is independent of this one and recovery does not need it to run (MVP §10 L678) | M0 |
| OD-KMS-10 | Reinstating revoked versions | (a) allowed with dual approval plus security admin as a forward transition; (b) never; data must be recovered from backups | Interim (M0 freeze, 6 November 2026): (a): old versions must stay recoverable while objects, WORM versions or backups depend on them (MVP §10 L680; CONF §13.3 L505 for the confidential phase) and the new revocation sequence keeps "never roll back" (MVP §18 L1321) | M0 |
| OD-KMS-11 | Destruction approvals and cooling period | counts 1-3; cooling 1-90 days (§3.24; #1668 refuses 0) | Interim (M0 freeze, 6 November 2026): 2 approvers excluding the requester; 7 days | M0 |
| OD-KMS-12 | Store value construction | (a) HKDF-salted AES-256-GCM (`kms-store-gcm-v1`); (b) AES-256-GCM-SIV if the pinned `aws-lc-rs` offers it | Interim (M0 freeze, 6 November 2026): (a) pending crypto review | M0 |
| OD-KMS-13 | TLS resumption on KMS listeners | (a) server issues no tickets in M1; (b) tickets with `psk_dhe_ke` only and rotation on policy/identity change | Interim (M0 freeze, 6 November 2026): (a): connections are long-lived; revisit only with handshake-cost evidence. Compatible with SEAM-15 §3.12.2 (clients may offer `psk_dhe_ke` resumption; a server that issues no tickets forces a full hybrid handshake); if (b) is chosen, the server must invalidate tickets on the SEAM-15 ticket-invalidation triggers (MVP §10 L730) | M0 (with SEAM-15) |
| OD-KMS-14 | Development local socket path: SEAM-12 lists `kms/kms.sock`, SEAM-19 lists `/run/nv-stx/kms/local.sock` | either | **Resolved (31 October 2026 verification):** SEAM-12 §3.3 (`kms.local`) now names `kms/local.sock` under the SEAM-19 layout and SEAM-19 §3.9 and §3.24 name `/run/nv-stx/kms/local.sock`; development state is `/var/lib/nv-stx/dev/kms` (SEAM-19) | closed |
| OD-KMS-15 | Role names for fleet KMS administration and officers, officer authentication when TiKV/CP-023 are down, and the signed authorization assertion type the KMS verifies (`KmsAdminRequest.authorization_assertion`, §3.19) | (a) `system.kms-admin` (System scope) and `node.kms-officer` (Node scope, bound on each KMS card and evaluated at its node authority, the SEAM-14 §3.9 node-scope form; named `system.kms-officer` before 31 Oct 2026) plus the `/v1/recovery` identity, with the assertion type `KmsAdminAssertion`; (b) reuse `system.security-admin` for both | **Closed in draft (2 November 2026, WP-M0-19 S1, with SEAM-14 OD-AUZ-27): (a).** The contract text is in place in SEAM-14 §3.20.1, SEAM-13 §3.19.1 (signing use `authz-assertion`, INV-ID-49) and §3.19 here. The KMS signer check ships in code only with CT-ID-52 proving both halves (WP-M0-19 task 4). (a): separation of key and platform duties (MVP §10 L667). The role catalogue and the assertion type are SEAM-14's (§1 non-goals there), so SEAM-14 records the decision and `KmsAdminAssertion` section, and this row follows it with the same default, including the signing key: the minter's `svc` leaf (`agent` on the KMS card for node authority, `storage` hosting CP-018 for cluster authority) under the SEAM-13 §3.19.1 signing use `authz-assertion` (SEAM-14 OD-AUZ-27) | M0 (owned by SEAM-14; with SEAM-17) |
| OD-KMS-16 | May sealed members campaign for leadership? | (a) no (campaign disabled while sealed); (b) yes and answer `KMS_SEALED` | Interim (M0 freeze, 6 November 2026): (a) if the selected library supports it; otherwise (b) with immediate leadership transfer after unseal | M0 |
| OD-KMS-17 | The "explicitly weaker" colocated production profile (MVP §10 L682). MVP §3 L218 says "production KMS placement is dedicated by default; combined LB/storage placement remains supported", which can be read either as LB+storage colocation or as KMS colocation on a production LB/storage card; SEAM-19 OD-DEP-28 holds the same question | offer in M1; offer at M3; never | **Closed: operator decision, 31 October 2026 (D16)**: not a production profile in the first release (M1); any later offer is decided at M3 with separate qualification and labels, never reported as the dedicated profile. The same decision closes SEAM-19 OD-DEP-28; `kms-custody-colocated-production` stays reserved and rejected (`ProfileNotImplemented`, SEAM-02 §3.12) (§3.2). Before closure the default was the same, with the L218 reading to be confirmed by the architecture owner at M0 | M0 (reading), M3 (offer); closed 31 October 2026 (D16) |
| OD-KMS-18 | Register ID kinds `0x0070-0x0076` in SEAM-02 | now; at implementation | **Resolved (31 October 2026 cross-seam reconciliation):** SEAM-02 §3.2 records `0x0070`-`0x0076` (`km`, `kv`, `ko`, `kb`, `kx`, `kc`, `kz`) with `0x0077`-`0x007F` reserved for KMS (OD-DM-20) | closed |
| OD-KMS-19 | Home of the optional RustCrypto provider: SEAM-01 puts `rustcrypto-pqc` in `nv-stx-kms-core`, MVP §20 L1477 puts KMS crypto in CP-022 | (a) keep in kms-core; (b) move to CP-022 | Interim (M0 freeze, 6 November 2026): (b) with SEAM-01 updated in the same change | M0 (with SEAM-01) |
| OD-KMS-20 | Provider connection pools: MVP §10 L667 allows shared pools, L732 requires per-namespace connection/session pools | (a) shared network connections only where the protocol authenticates per-namespace sessions over them, all sessions/logins per namespace; (b) everything per namespace | Interim (M0 freeze, 6 November 2026): (a) | M0 / M2 per provider |
| OD-KMS-21 | Multiple consensus groups per authority for scale ("shared group ... by default", MVP §10 L676) | (a) one group through M3; (b) sharded groups (never per namespace) | (a); revisit with M3 measurements | M3 |
| OD-KMS-22 | Limits: namespaces per authority, sessions per member, audit budget | placeholders of §3.24 | Interim (M0 freeze, 6 November 2026): measure in M0 on BF3, publish at M3 | M0 / M3 |
| OD-KMS-23 | Verifier co-located on KMS cards (MVP §3 L274 allows it) | (a) allowed as a separate process/uid with no shared credentials; (b) never | Interim (M0 freeze, 6 November 2026): (a) per SEAM-19 `kms-card` profile, with hardening record covering both | M0 (with SEAM-13, SEAM-19) |
| OD-KMS-24 | `EnsureKeyDomain` authorization: may CP-023 create a domain automatically when a namespace first selects a key-using feature? | (a) yes, under a namespace key policy grant; (b) only a key admin | Interim (M0 freeze, 6 November 2026): (a) for creation; destruction always needs key admins and approvals | M0 (with SEAM-14) |
| OD-KMS-25 | §3.6 `NXK1` table: the fields of StoreValueContext (0x0401), BackupSectionContext (0x0501) and TpmBundleContext (0x0601) sum to 60, 80 and 66 bytes, but the Bytes column says 62, 92 and 74 (found by WP-M0-16 task 2a, 1 November 2026; the other four rows agree). Which is the contract? | (a) the field lists win; correct the Bytes column to 60/80/66; (b) fields are missing; complete the layouts to 62/92/74 and list the added fields | **Closed (a)** (SEAM-22 document owner nv-stx, 1 November 2026): the field lists win and the Bytes column is corrected to 60/80/66; the fields bind enough (security check by the owner); the former 92/74 figures are recorded only as a hypothesis of an `authority_epoch` binding, which, if the M0 crypto review (OD-KMS-04/-12) wants it, becomes new context kinds 0x0502/0x0602, never a reinterpretation; implemented with `kms-store-gcm-v1` and CT-KMS-37 by WP-M0-16 task 2b | M0 (before `state/codec.rs` and `kms-store-gcm-v1`, WP-M0-16 task 2b) |
| OD-KMS-26 | `shamir-gf256-v1` field and encoding: §3.6 names GF(2^8) but not the reduction polynomial, the share x encoding or the coefficient order, which fix share compatibility across releases | (a) the AES polynomial x^8+x^4+x^3+x+1 (0x11B, FIPS 197 §4.2), byte-wise per secret byte, coefficient 0 = secret byte, x = officer index 1..=n, evaluation by Horner's rule; (b) another irreducible polynomial named here | Interim (M0 freeze, 6 November 2026): (a); conformance vectors in `crates/nv-stx-kms-core/tests/vectors/shamir-gf256-v1.txt` from an independent reference (`tools/fixture-ref/kms_ref.py`); XO decision, 1 November 2026: (a) is the recorded default, tagged `OD-KMS-26` in the code; the OD stays open until the OD-KMS-04 M0 review confirms the implementation | M0 (with OD-KMS-04) |
| OD-KMS-27 | `LeaseId` issuance: a pure `decide_lease` cannot draw an ID and SEAM-02 INV-DM-24 forbids deriving one, so the fresh `LeaseId` (0x0061) of an `Acquire` is drawn by the leader and carried in `LeaseProposal.lease_id` (§3.10, 0.2). Through which route? | (a) a direct `nv-stx-types/mint-ids` grant to nv-stx-kms for 0x0061 (not taken); (b) the `nv-stx-kernel` allocation API, which nv-stx-kms links (SEAM-01 §3.5, §3.6) | **Closed (1 November 2026, XO ruling): kernel route.** The nv-stx-kms leader draws `LeaseId` through the `nv-stx-kernel` allocation API (SEAM-01 §3.5; SEAM-02 OD-DM-17 (c)) and carries it in `LeaseProposal.lease_id`; no `mint-ids` grant to nv-stx-kms (CT-WS-23 DENY half, `ct_ws_23_kms_mints_through_the_kernel`); `nv-stx-kms-core` mints nothing | DEV-3 (WP-D3-14, with the service) |
| OD-KMS-28 | A cloud KMS or cloud HSM (for example AWS KMS or CloudHSM) as an external custody provider on generic hosts (§3.25.1 item 5) | (a) not in v1; (b) a CP-022 adapter for a cloud HSM with PKCS#11; (c) a cloud KMS API adapter | (a): roots never leave custody, and a cloud API adapter needs its own qualification and threat review; revisit with evidence | M1 |
| OD-KMS-29 | KMS state placement on generic production hosts (§3.25.1 item 3) | (a) host-local NVMe (instance store on EC2), loss treated as member replacement; (b) encrypted network block storage (EBS) | Interim (M0 freeze, 6 November 2026): (a): matches "never on a network or host-exported disk" and the architecture's independent local key state; qualification shows stop-and-replace under quorum | M0 |

## 13 Change protocol

A change to this seam updates, in the same change set (router skill `nv-stx-seams`; guarding skill
`.claude/skills/nv-stx-seam-kms-service/SKILL.md`):

1. This document: version, changelog, affected INV/CT/OD rows (IDs are append-only; retired IDs marked "Retired").
2. `crates/nv-stx-kms-core` (`SEAM_VERSION`), `services/nv-stx-kms`, `providers/cp-022-kms-adapters`, and
   `crates/nv-stx-kms-proto/src/admin.rs` (`ADMIN_SEAM_VERSION`) together.
3. `schemas/records/kms/*` (families, records, contexts, escrow, manifest, bundle) with regenerated golden fixtures
   in `schemas/records/kms/fixtures/`; `schemas/rpc/kms/v1/admin.proto`, `schemas/rpc/kms/v1/peer.proto`,
   `schemas/rpc/kms/peer-features.toml`; `schemas/errors/kms.v1.toml`; `schemas/telemetry/kms-audit-details.v1.json`
   and the `kms.*` rows (codes `0x0004xxxx`, `owner_seam = SEAM-22`, `details_schema` = that file) of SEAM-18's
   `schemas/telemetry/audit-kinds.v1.yaml` (no per-seam kind file, SEAM-18 §3.6);
   `schemas/config/kms-service.v1.schema.json`.
4. SEAM-15 when any server obligation, `KeyStatus` use, `AuthorityStamp` meaning, notice or wire behaviour changes;
   SEAM-02 for ID kinds and profile IDs; SEAM-13 for admission/peer-evidence use; SEAM-14 for roles; SEAM-17 for
   routes and SCC messages; SEAM-18 for audit kinds, sealing, reserve tiers or metrics; SEAM-19 for paths, units, presets or the hardening
   record; SEAM-20 for codes; SEAM-06 for clearance semantics; SEAM-24 for backup interplay; SEAM-11 for placement.
5. Every enforcement point tagged `// SEAM-22 INV-KMS-NN` that the change affects, plus the real consumers
   (nv-stx-storage, nv-stx-lb, nv-stx-agent, nv-stxctl, the PDK tools) rerun on the development card [ARCH] (PDE §7
   L148; MVP §21 L1563).
6. The architecture plans when a Section 4 contract or a §10 KMS decision changes [ARCH] (MVP §4 L349).

## 14 Source trace

| Requirement / statement | Citation |
|---|---|
| Shared `nv-stx-kms` on qualified dedicated BF3/BF4 cards when selected features need it | MVP header L6 |
| Three independently managed components; KMS shared fleet on separate cards, never per namespace | MVP §1 L10 |
| Default custody: dedicated DPU software KMS, trusted hardware/OS/firmware/admin boundary, qualified PQC; no FIPS/HSM/CC prerequisite | MVP §1 L26 |
| Confidential layer is a separate phase gate | MVP §1 L30; §10 L704 |
| Keys keep exclusive namespace ownership | MVP §1 L40; MKT L84 |
| BF3 eligible for dedicated KMS; qualified separately | MVP §2 L56; §19 L1408 |
| Optional external HSM/KMS; scoped KMS administration; verifier edges | MVP §3 L139-L145 |
| KMS service responsibilities | MVP §3 L165 |
| Verifier separate from key custody; no self-approval | MVP §3 L169, L274 |
| Dedicated placement by default; KMS omitted when unneeded | MVP §3 L218 |
| Dedicated enterprise KMS profile, three members | MVP §3 L228 |
| Single-DPU development with separate KMS process and single-member groups | MVP §3 L230, L236 |
| Baseline trusts DPU OS, firmware, security admins; three claim types | MVP §3 L260, L262 |
| Key release checks; peer admission before replication/unseal | MVP §3 L269 |
| Admission works without data-KMS; members admitted by trusted peers and security-admin bootstrap | MVP §3 L274 |
| Check authorization at every acquisition/renewal; no roots to lb/storage; admission not a bearer key | MVP §3 L276 |
| Lease/failure deadlines in M0; revocation stops grants; timeout never extends | MVP §3 L278 |
| Hardware-signature algorithms recorded separately from PQ transport | MVP §3 L280 |
| KMS owns namespace authority, policy, adapters, rotation, revocation; adapters inside boundary | MVP §4 L290 |
| No tenant native library in LB, storage or KMS | MVP §4 L302 |
| `KeyProvider` baseline and next-phase extension | MVP §4 L326; CONF L67 |
| Unknown required profiles/capabilities rejected | MVP §4 L333, L339; §18 L1325 |
| Shared database media encryption is not a customer wrapping key | MVP §6 L389 |
| Crypto isolation per namespace; shared KMS does not mix authority | MVP §6 L419 |
| Shared trusted KMS in the TCB; tenant code cannot join | MVP §6 L428 |
| Key versions block teardown; suspension denies new access; IDs tombstoned | MVP §6 L464 |
| COMPLIANCE protection irremovable; strict profile restricts key destruction | MVP §7 L545, L554 |
| Key envelopes preserved through rebuild and backup | MVP §7 L556 |
| KMS used only when a selected feature needs it | MVP §10 L617; §20 L1483; CPD L162 |
| Envelope encryption, random DEK, independent namespace hierarchy | MVP §10 L637 |
| Leased intermediate; pool mode; per-namespace HSM authorization | MVP §10 L641 |
| Roots stay in custody; same-provider rewrap; new bucket for provider change | MVP §10 L643, L657; MKT L485 |
| Outage, revocation deadline, recoverable versions for backups | MVP §10 L645 |
| Dedicated KMS: optional, independent of lb/storage, durable audit, no object bytes, no FIPS gate | MVP §10 L663 |
| Trust boundary and card hardening | MVP §10 L665 |
| One fleet, independent namespace roots and recovery material, no cluster-wide root, separate key administration, destructive-op approvals | MVP §10 L667 |
| Custody profiles table | MVP §10 L671-L674 |
| Stateful, 3/5 members, one voter per card, shared group, maintained consensus, quorum commit, no minority renewal | MVP §10 L676 |
| Independent local storage, recovery without S3/TiKV/console/own key, seal keys, no unseal secret beside DB, TPM never sole copy, remote unseal quorum, no secrets in CLI/logs/console | MVP §10 L678 |
| Replication only to admitted members over PQ; HSM keys never in Raft; old versions retained; fresh-card rebuild test | MVP §10 L680 |
| PQ TLS; no RDMA; development local transport; weaker colocated production profile | MVP §10 L682 |
| nv-stx supplies KMS policy, protocol, persistence, recovery; NVIDIA component limits; DOCA status mismatch; no NVIDIA KMS replacement | MVP §10 L686-L700 |
| PQC required when selected; KMS owns authority/provider/leases; hierarchies covered | MVP §10 L708 |
| Algorithm table; ML-KEM/ML-DSA rules; no invented combiner | MVP §10 L710-L718 |
| `aws-lc-rs` and `rustls`; restrict groups; RustCrypto optional; crate review; zeroization and randomness | MVP §10 L720-L724; §22 L1646; CONF L320 |
| `hybrid-kms` and `pqc-authenticated-kms`; separate properties; no ad hoc handshake | MVP §10 L726-L728; §21 L1580 |
| No weakening retry/failover; every hop protected; no 0-RTT; legacy classical explicit | MVP §10 L730; §12 L868 |
| Adapter rules, capability enumeration, per-namespace sessions, caller key IDs checked | MVP §10 L732 |
| Arm64 HSM qualification; `cryptoki ≥ 0.12.1` | MVP §10 L734; CHECK L247-L248 |
| HSM-backed profile rules; reject local decryption when all secrets must stay in HSM | MVP §10 L736 |
| Envelope fields; no cross-namespace reuse; zeroization covers KEM secrets and handles | MVP §10 L738 |
| PQ at boundaries only; bounded queues; stagger; fail closed; BF3/BF4 measurements | MVP §10 L740 |
| Same-profile rotation; root deletion cannot bypass retention; recovery without failed card | MVP §10 L742 |
| Restore with key recovery; key-server recovery test | MVP §14 L1011; COV §2 L54 |
| `keys` API/CLI contents and rules | MVP §15 L1075; ADMIN §4 L150; ADMIN §9.4 L315 |
| Unused data-KMS not unhealthy | MVP §15 L1027 |
| Audit and metrics rules | MVP §16 L1091, L1095, L1097 |
| Replacement card: fresh admission, no old card key | MVP §17 L1202; ADMIN §9.4 L319 |
| Acceptance tests 22-24 and 34 | MVP §18 L1319, L1321, L1323, L1342 |
| Key deletion refusal for retained data | MVP §18 L1302 |
| CP-022 inside KMS boundary; retained authority split | MVP §20 L1477, L1501; COV §4 L122 |
| Stage deliverables and exit evidence | MVP §21 L1570-L1573, L1580; PDE §7 L139-L154; CPD L249-L250 |
| Requirement coverage rows 20 and follow-ups 18-22 | MVP §22 L1610, L1642-L1646 |
| Pin crypto, profiles, trust/bootstrap, backup procedure, consensus, unseal, placement | MVP §23 L1682 |
| KMS role is a trust boundary, not per-namespace infrastructure; all transforms absent with no data-KMS | MVP §23 L1700, L1704 |
| Data keys unavailable before admission | ADMIN L46 |
| Billing never revokes keys | ADMIN §7 L239; MKT L669 |
| `/v1/recovery` restores KMS state | ADMIN §9.4 L320; COV §9 L228 |
| Development ordering and re-entry | ADMIN §9.5 L336, L344; DIST §2.1 L51, L57; PDE §3 L58, L64, L68 |
| KMS admin API coverage and PQC coverage | COV §2 L46-L47 |
| Recovery tests distinguish failure kinds | COV §3 L91 |
| Development data KMS only when tests need it | PDE §2 L35 |
| Registration grants no data keys | PDE L31 |
| Raw path makes no payload KMS call | MKT L48, L760; CPD L275; FUTURE-AI-DATA-CENTER-PLAN L195 |
| Shared KMS fleet as a role-level boundary | MKT L86; CPD L61; FUTURE-FEATURES L206; CONF L38, L50 |
| No second key authority from the plugin framework | MKT L125 |
| No tenant injection into KMS; no root KMS credentials in invocations | MKT L173, L392 |
| Confidential KMS placements and customer bootstrap | CONF §5.4 L216-L227; §5.7 L270-L278; L459-L460 |
| Key loss cannot silently destroy retained data (confidential-phase test; baseline basis is retained old versions and no retention bypass) | CONF §13.3 L505; MVP §10 L680, L742 |
| First MVP proves Rust PQ key-service integration when selected | MVP §1 L42 |
| Constraint 3: the BlueField owns or accesses the disks without a host storage service (fsp01 data disk fails it) | MVP §1 L48 |
| Development colocation loses its sole KMS on card failure | MVP §3 L236 |
| Baseline trusts approved DPU OS, firmware and security administrators; custody prerequisites | MVP §1 L26; §3 L260 |
| Admission result is never a bearer decryption key; no keys before admission | MVP §3 L276; §18 L1323; ADMIN §1.1 L46 |
| TPM release and recovery behaviour pinned | MVP §10 L694 |
| DOCA AES-GCM status unresolved; Arm software crypto qualified; no NVIDIA service replaces the KMS | MVP §10 L696, L700 |
| PQ key-management qualification axis | MVP §18 L1261 |
| Kernel function 4: key-release authority through the separate KMS when selected | MVP §20 L1437 |
| Future confidential layer never shares keys or recovery state with ordinary namespaces | MVP §4 L347 |
| Withdraw production credentials and KMS leases before unsigned admission | CPD L25; PDE §3 L58 |
| BF3/BF4 for selected KMS roles under their qualification | CPD §1 L59 |
| Raw records need no envelope, DEK or payload KMS call; unencrypted buckets are a supported baseline | MKT §6 L244, L247 |
| Leaving development mode rotates exposed keys and preserves identity/revocation floors | MKT §11 L529 |
| PQC KMS does not make package signatures, certificates or evidence PQ-compliant | MKT §14 L685 |
| Confidential C-phase timing and key-grant acceptance | MKT §16 L735; §17 L754 |
| Secret references with no readback (provider credentials) | COV §2 L64 |
| Licensing authority separate from KMS/signing authorities | COV §5 L140 |
| Raw storage creates no payload keys or key-revocation dependencies | FUTURE-FEATURES L205 |
| External HSM stays a declared integration, never a hidden replacement | PDE §2 L35 |
| No integration approves its own identity or key release; PKA classical only | NVI L91, L99 |
| `KeyProvider` is a proposed greenfield contract | CHECK L139 |
| ARR accepted as the unseal authority: restore-only, never decrypts customer data, k-of-n officers (OD-KMS-03 closed; INV-KMS-41, CT-KMS-43) | Operator decision, 31 October 2026 (D14), `PLANS/implementation/OPERATOR-DECISIONS.md`; an interpretation of MVP §10 L667, L678 (text unchanged) |
| No colocated KMS production profile in M1; any later offer decided at M3 (OD-KMS-17 closed) | Operator decision, 31 October 2026 (D16); MVP §10 L682 |
| M0 single-member prototype is `nv-stx-kms-core` plus the `kms-feasibility` example (WP-M0-16); `services/nv-stx-kms` at DEV-3 (WP-D3-14) | Operator decision, 31 October 2026 (D17) |

## Changelog

<!-- nv-stx:seam-changelog begin (generated: add a fragment under PLANS/architecture/seams/changelog/SEAM-22/, then the train's stamp PR runs `cargo xtask seam-stamp`; never edit this block) -->
| Version | Date | Change |
|---|---|---|
| 0.1 | 31 October 2026 | Initial draft for the M0 freeze |
| 0.1 | 31 October 2026 | Verification pass: corrected citations (INV-KMS-25 to MVP §3 L232; stale sibling-seam line references replaced by section references (SEAM-01 §3.3, §3.14; SEAM-17 §3.24.1; SEAM-18 §3.12; SEAM-20 §3.6, §3.15; SEAM-19 OD-DEP-28), because sibling documents are still changing); retagged statements the architecture does not make (status value `not_used`, ECDSA P-384 in M1, DOCA unused in M1, destroyed-version non-revival, lost-version reporting, assertion verification, audit-reserve choice); marked the ARR escrow design conditional on OD-KMS-03 and narrowed INV-KMS-04; removed the claim that TiKV is already qualified on the platform; made the fsp01 and stage rows honest (no host-isolation evidence, no BF4, no multi-card, host-exported disk excluded from KMS state); added coverage for custody prerequisites, bearer-key rule, TPM pinning, legacy-classical profile, PQ-claim scope, end-to-end proof, shared-HSM and mechanism-name rules, provider-credential references, development-mode transitions and the C-phase gates; added INV-KMS-39/40 and CT-KMS-41/42; closed OD-KMS-14 |
| 0.1 | 31 October 2026 | cross-seam audit fixes: per-key-policy generation is SEAM-02 `KeyPolicyGeneration` (§3.4, §3.9 `policy_generation`, `LeaseRecord.policy_generation`), no longer a local `PolicyGeneration`; `KeyPolicyRecord.allowed_roles` is a set of SEAM-15 `KmsClientRole` and §3.10 check 4 maps it from the admitted SEAM-02 `ServiceRole`; timestamps typed with SEAM-06 types (`MemberClaim.observed_at` and bundle `created_at` as `UnixMillis` + `TimeQuality`; `admission_expires`, `ApprovalRecord.expires_at`, policy `not_before`/`not_after` as `UnixMillis`; `LeaseProposal.leader_received_at` and `LeaseRecord.issued_at` as `QualifiedNow`, used only on the denying or shortening side), replacing the trait name `TrustedTime` as a value type; hardening `Claim<T>` renamed `MemberClaim<T>` and the local `ClaimClass` declaration removed in favour of `nv_stx_types::ClaimClass`; `kms.client` serves `nvkms/1` only to nv-stx-lb and nv-stx-storage, `nvkms-admin/1` and the remote agent path removed, `KmsAdmin` only via the KMS card's `agent.mgmt` and SCC (§1, §3.1, §3.16, §3.19, §11), OD-KMS-01 closed; no IDs renumbered |
| 0.1 | 31 October 2026 | Cross-seam reconciliation: `RecoveryGeneration` is a SEAM-02 §3.8 generation and `AuthorityEpoch`/`SekGeneration`/`RevocationSeq`/`AuditIndex` are KMS-private scalars; `EscrowContext.secret_generation` absence fixed by `secret_kind`; `kms-custody-colocated-production` cited as the SEAM-02 §3.12 row; OD-KMS-18 closed (SEAM-02 §3.2, OD-DM-20); nv-stx-agent links `nv-stx-kms-proto` (module `admin`), nv-stxctl links neither KMS crate and uses only the `keys` group; SCC `StatusReport` → `Readiness`; §3.19 routes use SEAM-17 path-segment actions, `/v1/recovery` cites SEAM-17 §3.19, `nv-stxctl keys backup export` and `keys officer receive-share` (SEAM-17 §3.24.2); `kms.lease.denied` → `kms.release.denied` and the `kms.*` kinds contributed as rows of `audit-kinds.v1.yaml`; K1 audit stores exact `nvstx.audit.v1` bytes (0x2260), is sealed by the SEAM-18 kernel sealer into `AuditBatch` v1 (new family 0x62, struct 0x2262; `SealAuditBatch`), uses the SEAM-18 R2 cursor (family 0x61, struct 0x2261; `AckAuditBatch`, op 0x0403) and no per-record hash chain; K1 reserve follows the SEAM-18 §3.9 tiers with `TEL_AUDIT_RESERVE_FULL` and recorded exemptions, `KMS_AUDIT_UNAVAILABLE` retired before first use, failed commits are `KMS_QUORUM_UNAVAILABLE` (§3.10 row 12, §3.24, §6, CT-KMS-09); KMS members also hold an `svc` leaf (role `kms`) only as a `verifier.api` client; `KmsAdminRequest` field 3 is SEAM-02 `PrincipalContext`, field 4 the SEAM-14 `KmsAdminAssertion`, officer role renamed `node.kms-officer` and OD-KMS-15 deferred to SEAM-14; `Restoring` domain admits restore-scoped `backup-wrap` `UNWRAP` and `metadata-value` `OPEN` staging leases after target admission and none while promoting (§3.8 `RestorePhase`, §3.10 row 3, R4, CT-KMS-34); destruction guard 3 has no operator override; ECDSA P-384 at M1 retagged [PROPOSED] (OD-KEY-08) in §3.5, §3.9, §3.21 and §5; no ID renumbered |
| 0.1 | 31 October 2026 | Cross-seam adjudication: CP-022 reaches `nv-stx-kms-core` only through module `custody`, via SEAM-01's new `layers.toml` `[kms-providers]` edge (SEAM-01 §3.3, CT-WS-37); `custody` re-exports the types its signatures name and the safe locked-memory types and exposes no policy, state, seal, admin, revocation, destruction or backup API (§1, §3.1, §3.17 rule row, §11); no ID renumbered |
| 0.1 | 31 October 2026 | Cross-seam adjudication (version unchanged, pre-freeze): nv-stx-kms verifies the `KmsAdminAssertion` signer per SEAM-13 §3.19.1 (an `svc` leaf `agent` of its own card for node authority, or `storage` for cluster authority, with the chain in COSE `x5chain`). `svc` CAs now anchor those signer chains as well as `kms.client` TLS (§3.5). Stale 'being added' references to SEAM-13 §3.20 and SEAM-14 §3.20.1 removed (§3.5, the §3.19 proto comment, §11). The OD-KMS-15 default mirrors SEAM-14 OD-AUZ-27 |
| 0.1 | 31 October 2026 | Cross-seam convergence round 1: CP-022 → `nv-stx-kms-core` edge, module `custody` only, through SEAM-01 `[kms-providers]` with `custody` re-exports and no policy/state/seal/admin/revocation/destruction/backup API (§1, §3.1, §3.17, §11, CT-WS-37); `KmsAdminAssertion` signer is the minter's `svc` leaf (`agent` of this card for node authority, `storage` for cluster authority) under SEAM-13 §3.19.1 `authz-assertion`, and `svc` CAs anchor those signer chains (§3.5, §3.19 proto comment and transport, §11, OD-KMS-15 default mirroring SEAM-14 OD-AUZ-27); the CP-023 → KMS card `agent.mgmt` hop cites SEAM-17 §3.21.3, SEAM-12 E-23 and the SEAM-13 §3.13.1 `plugin-worker/q/cp-023` leaf (§3.19); no ID renumbered |
| 0.1 | 31 October 2026 | 31 October 2026: operator decisions D1-D23 recorded; OD-KMS-03 closed (D14, architecture-owner ruling: ARR is the unseal authority on three terms: it only restores the KMS itself, never decrypts customer data and needs k-of-n officers to use; an interpretation, MVP §10 L667 and L678 unchanged), with the conditional wording replaced by "settled by OD-KMS-03 (closed, D14)" and the terms stated in §3.5 (ARR row and honesty note), INV-KMS-04, INV-KMS-36 and §7; new INV-KMS-41 and CT-KMS-43 state and test the terms (appended, DEV-3 evidence list extended), and the U3 TPM path is flagged for a check against the k-of-n term before its profile is offered; OD-KMS-17 closed (D16: no colocated production profile in M1, any later offer decided at M3) and §3.2 updated; §9 M0 row amended to the plan's reading (D17: `nv-stx-kms-core` plus the `kms-feasibility` example of WP-M0-16; `services/nv-stx-kms` at DEV-3, WP-D3-14) and the DEV-3 row names WP-D3-14; §14 rows added; version unchanged (0.1, pre-freeze) |
| 0.1 | 1 November 2026 | WP-M0-16 task 2a: OD-KMS-25 recorded (three `NXK1` rows whose field lists disagree with their byte counts; those contexts and `kms-store-gcm-v1` wait for it) and OD-KMS-26 recorded (`shamir-gf256-v1` field polynomial and encoding; default the AES polynomial 0x11B); notes under the §3.6 `NXK1` table; version unchanged (0.1, pre-freeze) |
| 0.1 | 1 November 2026 | D25-D29 sweep (lane nv-stx, doc owner): §2 and §9 fsp01 facts name the D26 pin (firmware 32.50.1002, BFB `bf-bundle-3.5.0-89_26.07_ubuntu-24.04_prod`, DOCA 3.5.0098, Ubuntu 24.04.4, glibc 2.39); the §9 thermal note follows D25 (`card-guard` heartbeat, throttle-signal pull-back); the development state location `/var/lib/nv-stx/dev/kms` already matches D28 (a); share expiry and unseal window unchanged; version unchanged (editorial, no contract change) |
| 0.1 | 1 November 2026 | OD-KMS-25 closed (a) by the SEAM-22 document owner: the §3.6 `NXK1` Bytes column corrected to 60 (StoreValueContext), 80 (BackupSectionContext) and 66 (TpmBundleContext); a future `authority_epoch` binding would be new kinds 0x0502/0x0602; OD-KMS-26 records the XO decision that (a) is the recorded default (still open until the OD-KMS-04 review); WP-M0-16 task 2b implements the three contexts, `kms-store-gcm-v1` and CT-KMS-37; version unchanged (0.1, pre-freeze) |
| 0.2 | 1 November 2026 | Lane nv-stx7, WP-M0-16 task 3 (`decide_lease`, CT-KMS-06). §3.10: `LeaseProposal.lease_id` (the leader's fresh ID for `Acquire`, the renewed lease for `Renew`; `LeaseKind::Renew` carries no ID), because a pure apply-time decision cannot draw a random ID and SEAM-02 INV-DM-24 forbids deriving one; the leader's nv-stx-kms draws it through the kernel route (OD-KMS-27, closed: the nv-stx-kernel allocation API of SEAM-01 §3.5, enforced by `ct_ws_23_kms_mints_through_the_kernel`; SEAM-02 OD-DM-17 (c)), and `nv-stx-kms-core` mints nothing; `SessionFacts.evidence_expires` for the row 9 evidence term and `admitted_role` in `Recipient`; `SessionScope` = `NamespaceScope`; `Granted { record, renew_after_ms }`; `DenyDetail { row, code }`; `StateView` reads listed; apply-time rows (1, 2 expiry, 2a, 3, 4, 5, 6, 8, 9, 12) evaluated in table order with the first refusal returned; renewal rules; the exact row 9 jitter function; row 6 looks a key version up only within the session's namespace scope, so another namespace's key reads as missing (no cross-namespace disclosure); `DekBatch`, `Unwrap`, `Rewrap` named as a later slice. §12: OD-KMS-27 (`LeaseId` issuance route) recorded and closed by XO ruling (1 November 2026): the kernel route, no `mint-ids` grant to nv-stx-kms. No record, wire or ID change; no INV or CT added or renumbered |
| 0.3 | 1 November 2026 | Lane nv-stx7, WP-M0-16 task 3 (`decide_lease` slice 2, CT-KMS-06). §3.10: `LeaseKind::DekBatch { count, bep, suite_code, wrapped_digest }` and a "Pool batches" paragraph: the leader generates and wraps the batch before proposing (plaintext DEKs never in the log; only the proposing leader answers; a lost batch is replaced by the client's retry), `selector = Exact`, the `wrapped_digest` definition, the shape checks (`ops = WRAP`, `mode = prewrapped-pool`, `count` within `pool.max_batch` and 256), row 5 BEP checks (namespace-scoped lookup, security domain, a `none` (0x0201) or 0x0000 BEP suite refused per SEAM-02 INV-DM-13/-14, `suite_code` mismatch → `ENVELOPE_INVALID`), row 6 `Active` only, no restore-staging batch and no pool-lease renewal; `StateView` gains the namespace-scoped BEP read and `PolicyView` `pool.max_batch`. A missing blank line before the row table is restored. No record, wire or ID change; no INV, CT or OD added or renumbered |
| 0.4 | 1 November 2026 | Lane nv-stx7, WP-M0-16 task 3 (`decide_lease` slice 3, CT-KMS-06). §3.10: `LeaseKind::Unwrap { items }` and `LeaseDecision::Unwrapped` with a "Remote unwrap" paragraph: whole-entry shape (`ops = UNWRAP`, `mode = prewrapped-pool`, 1..=64 items, a purpose that requires a security domain), rows 1, 2, 2a, 3 (`Active` only: never a restore-staging lease, §3.8), 4, 5, 8 and 12, the row 9 evidence term without a clamp; per-item checks (a)-(h) in order (KEY_CONTEXT decode, BEP consistency, purpose, authority, the namespace-scoped BEP, WRAPPED_DEK decode and `RELEASE_MODE`, the namespace-scoped version lookup so another namespace's key reads as missing (SEAM-15 INV-KEY-10, CT-KEY-09), and `WrapContext v1` derived from KMS-held facts (SEAM-15 INV-KEY-14)); no lease record, one K1 record per entry, no `RequestDedup` row. `StateView`'s BEP projection gains the suite version. The "later slice" sentence now names only `Rewrap`. No record, wire or ID change; no INV, CT or OD added or renumbered |
| 0.5 | 1 November 2026 | Lane nv-stx7, WP-M0-16 task 3 (`decide_lease` slice 4, CT-KMS-06). §3.10: `LeaseKind::Rewrap { to, items }` and `LeaseDecision::Rewrapped` with a "Same-profile rewrap" paragraph: whole-entry shape (`ops = WRAP \| UNWRAP`, 1..=64 items, a purpose that requires a security domain; `mode` not read), rows 1, 2, 2a, 3 (`Active` only), 4, 5 and 12, the row 9 evidence term; per-item checks (a)-(j) in order (KEY_CONTEXT decode, purpose, authority, the namespace-scoped BEP, WRAPPED_DEK decode, the item's release mode in policy (row 8), `to` later than the source, the namespace-scoped source (`DecryptOnly` only) and target (same key ID, `Active` only) per the §3.7 table, and both `WrapContext v1` values derived from KMS-held facts); the new WRAPPED_DEK keeps `wrap_alg` and `RELEASE_MODE`; no DEK leaves the KMS. The `LeaseKind` sentence no longer defers `Rewrap`. No record, wire or ID change; no INV, CT or OD added or renumbered |
| 0.6 | 2 November 2026 | D35 contract PR (a), the `generic-host` deployment profile (operator directive D35; XO decisions D35.1, D35.3, D35.4 and D35.5 of 2 November 2026; D35.2 pending with the operator). New §3.25 "Deployment profiles (D35)" cites MVP §24 and SEAM-19 §3.28. Until the operator decides D35.2, a generic host runs only the colocated development KMS (`kms-custody-colocated-dev`), with no production key release. The dedicated BF3/BF4 KMS card authority and custody text is the `bluefield` profile, with same-line markers on the header row, §1, the §2 `nv-stx-kms` row, the §3.2 dedicated-profile sentence and the `kms-custody-dedicated-dpu` row; its wording is otherwise unchanged. Generic production custody (for example the U3 TPM fit) is PR (b) and is recorded only as pending D35.2 (SEAM-13 OD-ID-26). No ID added. No BlueField rule is relaxed. No rule here is tagged D35 item 2 or 3; the generic host itself is not deployable until SEAM-19 §3.28's item-2 rules land |
| 0.7 | 1 November 2026 | Lane nv-stx7, WP-M0-16 task 3 (`decide_lease` follow-on; with SEAM-15 0.6). Written as 0.6 and renumbered 0.7 at the rebase after #260 landed, as agreed with nv-stx. §3.10 "Canonical encodings": the DM-CBE/1 bytes of `LeaseProposal` (new struct code `0x2280` in a new `0x2280-0x22FF` block for replicated command payloads, added to `schemas/records/dm/struct-codes.v1.json`) and of `LeaseRecord` (`0x2220`, the §3.10 field order), with the embedded `SessionFacts`, `Recipient`, `PoolInfo`, `UnwrapItem` and `RewrapItem`, the `LeaseKind` and `LeaseState` variant codes, the ordered item sequence (count ≤ 64) and the decoder's refusal order; golden vectors from the independent reference `tools/fixture-ref/lease_cbe_ref.py`. `SessionFacts` in the entry does not carry `node_mode`/`development_epoch` (decided at HELLO). The `0x2220` field list is unchanged. No existing byte or ID changes; no INV, CT or OD added or renumbered |
| 0.8 | 1 November 2026 | Lane nv-stx7 (the K1 follow-up of SEAM-18 OD-TEL-22, with SEAM-13 0.8 and SEAM-18 0.8; written as 0.7 and renumbered 0.8 at the rebase after #260). Each member's `svc` leaf (role `kms`) is widened from a `verifier.api` client only to that client use plus the K1 `audit-seal` signer (SEAM-13 §3.19.2), and it is still never presented on `kms.client` or `kms.peer`. This is reflected in the header, §3.5 and the §11 SEAM-13 row. The §3.23 Sealer row now names the key: the unsealed leader signs each K1 `AuditBatch` with its own `kms` leaf over SEAM-18 `seal_input`. With no valid leaf it seals unsigned (SEAM-18 §3.8) and never signs with another key. This replaces the "service identity key (algorithm SEAM-13, OD-TEL-14)" text that predated SEAM-18 0.5. No record, wire or ID change; no INV, CT or OD added or renumbered |
| 0.9 | 2 November 2026 | Lane nv-stx7, WP-M0-16 task 3 (`kms-feasibility` slice 1b; written as 0.8 and renumbered 0.9 at the rebase after #260 landed, per the "whoever lands second renumbers" rule agreed with nv-stx). §3.14 "Canonical encodings": the DM-CBE/1 bytes of `EscrowRecord` `0x2205` (scope and secret-kind codes, the consistency rules) and of `UnsealManifest`, a new struct code `0x22A0` in a new block `0x22A0-0x22BF` for KMS documents outside the state store (a `schemas/records/dm/struct-codes.v1.json` row, SEAM-02 §3.16a registry class, no SEAM-02 version change). §3.10's command block narrows from `0x2280-0x22FF` to `0x2280-0x229F`; only `0x2280` was assigned, so no code moves. Also: the manifest rules, its signing input, and the refusal order. `ReleaseFloor` is defined as SEAM-19's anti-rollback pair `{artifact_name, security_version}`. `Signature` becomes a list of SEAM-15 §3.18 entries, because M2 adds ML-DSA-65 beside ECDSA P-384. §3.6: a new `NXK1` kind `0x0102 ArrCommitContext` (34 B) fixes the "authority ‖ epoch ‖ gen" widths of `arr_commitment`. INV-KMS-31 points to SEAM-15 OD-KEY-23 (open). Golden vectors come from the independent `tools/fixture-ref/escrow_manifest_ref.py`. No existing byte, wire field or ID changes; no INV, CT or OD added or renumbered |
| 0.10 | 2 November 2026 | WP-M0-19 S1 (lane nv-stx for the freeze WP; owner consent nv-stx7). **OD-KMS-15 closed in draft at (a)**, following SEAM-14 OD-AUZ-27, which owns the decision. The row adds the CT-ID-52 condition: the signer check ships only with both halves proven. No other row, byte, wire field, INV, CT or code changes; `SEAM_VERSION` (`nv-stx-kms-core`) and `ADMIN_SEAM_VERSION` (`nv-stx-kms-proto::admin`) are 0.10 |
| 0.11 | 2 November 2026 | D35.2 generic-host production custody (lane nv-stx7, owner; reviewer nv-stx; SEAM-19 owner for the hardening-record fields; operator ruling D35.2 of 2 November 2026, recorded in MVP §24 item 2). **§3.25:** "D35.2 is pending" replaced by the decision; new §3.25.1 [PROPOSED]: profile `kms-custody-dedicated-host` (dedicated generic hosts, same quorum and ARR terms as the card profile, `separation = host` reported); a generic hardening record (fields proposed to SEAM-19); state on host-local NVMe with instance-store loss as member replacement (OD-KMS-29); U3 available on generic hosts after the same qualification; cloud custody deferred (OD-KMS-28). The SEAM-19 owner (lane nv-stx; nv-stx6 reviewing) reviewed items 2 and 3: they accept the record in principle as the generic twin of SEAM-19 §3.25, to be defined in SEAM-19 0.20. Production instance-store placement is kept apart from the development state on the EBS root (§3.28.4). `mlockall` goes through the preset fit, and the EC2 rows move to §3.28.4 in 0.20. Every host and TPM fact is qualify in M0. **Added:** INV-KMS-42, CT-KMS-44, CT-KMS-45, OD-KMS-28, OD-KMS-29. With SEAM-13 0.11 and SEAM-15 0.11. No code beyond the version stamps |
| 0.12 | 2 November 2026 | D35.2 slice 1 (lane nv-stx7, owner; reviewer nv-stx; with SEAM-15 0.13, SEAM-13 0.12, SEAM-14 0.10 and SEAM-02 0.17). §3.10 canonical encodings: `SessionFacts.transport` embeds `KeyTransportReport` v1 or v2 (SEAM-15 0.13); `LeaseProposal` stays schema 1; a leader embeds v2 only under a `min_software` that decodes it (INV-KMS-29). §3.25.1: the bytes of `separation = host` are SEAM-15's v2 field 16; the addendum threat-model pointer, AWS inside the TCB on EC2 (T3), and custody reports surfacing the admitting decision's trust root (nv-stx's #385 review). New CT-KMS-46 (v2-embedding `LeaseProposal` golden `v-p-transport-v2-host`; the v1 goldens unchanged, the report-version probe moved from 2 to 3). OD-KMS-30 not opened (addendum §5). Code: `SEAM_VERSION` 0.12 in `nv-stx-kms-core` and `ADMIN_SEAM_VERSION` 0.12 in `nv-stx-kms-proto::admin` |
| 0.13 | 3 November 2026 | D35.2 slice 2b (lane nv-stx7, owner; reviewer nv-stx; with SEAM-13 0.15). Attestation wired to custody: §3.25.1 item 1 names the one member custody decision `authority::admit_member` (evidence facts of the SEAM-13 device decision, other roles, hardening verdict → profile, `separation`, `trust_root`) and `authority::check_report` (a member's `KeyTransportReport` must match its admission); §3.3 points the card preflight's custody half to it. Enforcement points INV-KMS-42, -38, -27, -28. CT-KMS-44: the unit part runs. `nv-stx-kms-core` gains a dependency on `nv-stx-identity` (default features only, never `verifier`; SEAM-13 INV-ID-32) for the SEAM-13 types it reads. No new INV, CT or OD. Still owed: the SEAM-19 0.20 generic record and the SEAM-13 decision codec that feed the facts. Code: `SEAM_VERSION` 0.13 in `nv-stx-kms-core` and `ADMIN_SEAM_VERSION` 0.13 in `nv-stx-kms-proto::admin` |
| 0.14 | 4 November 2026 | The attestation move, with SEAM-13 0.25 (lane nv-stx7, owner; HELD). Neutral Rust names, wire bytes unchanged: `CustodyProfile::TpmBootstrap` → `HardwareSealedBootstrap` (string `"kms-custody-tpm-bootstrap"` unchanged), `NxkKind::TpmBundle` / `TpmBundleContext` → `SealedBundle` / `SealedBundleContext` (§3.6 row 0x0601; kind 0x0601, 66 bytes and the `kms-kwp-ctx-v1` vectors unchanged, the vector case label `tpm-bundle` kept). §3.25.1: `CustodyProfile::evidence_codes`; INV-KMS-42 reads "a current decision in a provider format the custody profile names" (SEAM-13 table code 4). The hardware-sealed bootstrap mechanism is CP-022's when `CustodyProvider` lands (no mechanism in core today). Tests renamed with byte-identical vectors (`ct_kms_05_backup_and_sealed_bundle_context_fields_bind`; CT-KMS-44 helpers name codes); new `ct_kms_44_profiles_name_their_evidence_codes`. No new INV, CT or OD. SEAM-15 text names none of the renamed identifiers, so SEAM-15 is unchanged. Code: `SEAM_VERSION` 0.14 in `nv-stx-kms-core` and `ADMIN_SEAM_VERSION` 0.14 in `nv-stx-kms-proto::admin` |
| 1.0 | 6 November 2026 | M0 freeze (operator decision 7b.2, 6 November 2026; WP-M0-23; `PLANS/implementation/M0-FREEZE-D20-BATCH.md`): the document as on main is the frozen 1.0 contract. The 19 open decide-by-M0 ODs of §12 take their recorded default as the interim contract (D20 batch, F51 form "Interim (M0 freeze, 6 November 2026): …"; the default text is unchanged). Header: schema paths not yet created move to the "Planned schemas" row; the Version and Status rows say frozen, no longer draft. No section, ID, code or default changed |
| 1.0 | 8 November 2026 | Lane nv-stx7's docs rows owed by #1563 (WP-D3-14 task 4 slice 1, kms-core `custody` and CP-022 software custody): §3.17 records where the code differs from the trait sketch. `CustodyProvider` is synchronous (no async runtime in kms-core; the service runs the calls on a blocking thread). The re-check is `NamespaceSession::execute` in kms-core, and providers implement `ProviderSession::perform`. `open_namespace` returns `Box<dyn ProviderSession>` and `NamespaceSession::open` binds the scope. `Wrap`/`Unwrap` take the typed `WorkingKeyWrapContext` (`NXK1` 0x0302); `Wrap.secret` is `&SecretSlot`; `GenerateKek` has no `parent` yet. `CustodyCapabilities` has `wrap_algs`, `sig_algs` and `non_exportable_roots` so far. `CustodyError` maps to SEAM-15 `KeyStatus` until the §6 `KMS_*` codes are registered. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 9 November 2026 | Merged #1619 (S4.14 slice 1, lane nv-stx7): §3.21 "Product reader and writer": `nv-stx-kms-core::backup` (`assemble_bundle`, `verify_bundle(bytes, ausk_public)`); verifying needs only the bundle and the pinned AuSK public key (no share, no ARR, no live KMS); over 16 MiB is refused; the 16 `RefusalKind` strings; the local `nv-stx-kms backup verify` is its CLI. `schemas/records/kms/backup-bundle.v1.md` names the product reader and writer. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 9 November 2026 | Merged #1668 (WP-D3-14 task 6 slice 1, lane nv-stx7): §3.20 "The guard evaluator as built" (`nv_stx_kms_core::destroy::evaluate`). Guard 1 depends on the phase: `Retired`/`Revoked` at request, `DestroyPending` once cooling ends and in `ProviderOperation::Destroy`, so a cancelled intent is refused. Guard 2's clearance is keyed on the exact `KeyRef` plus the namespace, never a bare version. Guard 5 refuses `destroy_approvals` = 0. Guard 7 refuses `KMS_STATE_CONFLICT`, refuses cooling outside 1-90 days at every phase and treats missing time as a refusal. Guard 8's reasons are the §3.11 reasons plus `Billing` and `Licensing`. OD-KMS-11's option range reads 1-90 days, matching §3.24. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 9 November 2026 | Merged #1469 (WP-D3-14 combined, lane nv-stx7; supersedes #1457, #1464): §3.12 records the store as built. Family `0x01` gains `01‖"ausk"‖key_id` → `AuskRecord` 0x2206 (the AuSK PKCS#8 under `kms-kwp-ctx-v1`, SEK, `SealContext` `key_class` 6), and the families `0x18` BucketProfile (0x2218), `0x19` Assignment (0x2219), `0x23` LeaseExpiry (index) and the `31` feed watermark (0x2232) are added. The `0x7F` Meta names are `store_format`, `store` (`StoreMetaRecord` 0x227F) and `store_sig`, the AuSK `RecordSignature` list over `"nvstx-kms-store-meta-v1" ‖ store_format ‖ StoreMetaRecord`, verified against the pinned AuSK keys before unseal and failing closed with `KMS_STATE_CORRUPT`. §3.7's `KeyClass` sketch reserves `SealContext` `key_class` 6 for the AuSK seal. §3.6's `kms-kwp-ctx-v1` row (queued as "§3.4 :379") is corrected: the SEK seals the AuSK, not the NSK. §3.10: `DenyRow::StateFault` refuses an entry decided over a faulted read (`KMS_STATE_CORRUPT`). Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 9 November 2026 | Merged #1641 (S4.14 task 7 slice 2, lane nv-stx7): §3.21 "Product export": `nv-stx-kms backup export --state DIR --out FILE --share-fd N...` reads shares only from inherited descriptors, never reopened, never from argv, the environment or a path (INV-KMS-13/23). The AuSK anchor is the store's sealed `AuskRecord`, and the manifest is read only from `unseal/manifest.v1`. The header `min_software` is the maximum of the manifest, `AuthorityRecord` and Meta floors (`floor-incomparable` otherwise). The output is O_EXCL 0600, hard-linked and never replaced. The result is one stdout line, `verdict=EXPORTED` or `verdict=REFUSED reason=<kind>`, and there is no management route. "Startup refusals": every `nv-stx-kms` startup refusal also writes one stderr line, `nv-stx-kms <sub>: <kind>: <reason>` (kind `usage`, `config` or `internal`). Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 9 November 2026 | Merged #1641 (S4.14 task 7 slice 2, lane nv-stx7; owner text of nv-stx7): §3.21 "Startup refusals": every startup refusal writes one stderr line `<who>: <usage\|config\|internal>: <reason>`, where who is `nv-stx-kms <subcommand>`, or `nv-stx-kms` for an unknown subcommand, whose word is never echoed (`services/nv-stx-kms/src/main.rs` `refusal_line`); this replaces the earlier `nv-stx-kms <subcommand>: …` form, which did not match an unknown subcommand's line. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 10 November 2026 | Merged #1479 (a187f97d8, WP-D3-14, lane nv-stx7) and #1683 (5630872d0, WP-D3-14 task 6 slice 2, lane nv-stx7). For #1479: §3.14 "As built" gives the `seal::unseal::{unseal_sek, open_store}` order (Meta and manifest signatures against the pinned AuSK before any share is used; ARR rebuilt and checked in a locked slot; SEK escrows into the SEK arena; canary; sealed AuSK; open; `verify_records`) and keeps ARR, SEK and AuSK only in locked arena slots, failing closed (INV-KMS-31). It also gives the `nv-stx-kms serve` start forms (`--config` always sealed; `--share-fd N` per share, never 0-2 or repeated), and the `UnsealManifest` sketch now says its signatures are checked before unseal. §3.12: the store is `<state-dir>/state/kms-state.redb`, created only by `Store::genesis`; an absent, emptied or never-applied store is `KMS_STATE_CORRUPT`. §3.11: `kms-feasibility key-revoke` reports every refusal as `verdict=NOT_REVOKED` (exit 2), and nothing retries it. For #1683: §3.12 adds family `0x1A` VersionSealLog (struct `0x221A`). §3.20 "Destruction as built" covers the `DestroyIntent` bytes, the intent written when only guard 5 fails, approvals kept on the intent with a 24 h expiry and frozen at the commit, and a cancel returning a `Revoked` version to `Revoked` (§3.7 diagram). It adds the new `erasure_state` `pending_compaction`: `live_destroyed` only when compaction and a raw scan of the store file find no logged nonce, with device remnants out of scope. §3.19 and §3.24 give the approval expiry as built. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 19 November 2026 | Daily docs 20261119: §3.20 guards 2 and 3, recorded as built (owner nv-stx7 per the ruling to nv-stx5 on S4.18 e-2; reshaped to SEAM-06 owner nv-stx8's ruling of 17 November 2026, model A with a typed cause; code #2826). `DestroyFacts.clearance` is the issuer's `ClearanceAnswer = Result<KeyRetentionClearanceView, ClearanceRefusal>` (SEAM-06 1.0-03), no longer an `Option`. Guard 2 maps the cause (`DestroyRefusal::as_str`, `crates/nv-stx-kms-core/src/destroy.rs:236`): `BackupDependency` and `BackupCoverageUnknown` are `KMS_BACKUP_DEPENDENCY` (CT-BAK-45, no override; the operator path is to retire the backups or backfill the coverage row); `RetainedRecords` and `Uncertain` are `KMS_RETENTION_BLOCKED`; `NotIssued` is `NoClearance`, `KMS_RETENTION_BLOCKED`. Guard 3 keeps the clearance's `data_backups: BackupDependencyRead { None, Found, Unknown }` as defence in depth: `Found` counts as a dependency (`KMS_BACKUP_DEPENDENCY`), and `Unknown` or no clearance is `BackupDependencyUnknown` (`KMS_BACKUP_DEPENDENCY`, fail-closed); only `None` lets the existing counts decide. `nv-stx-kms` links no metadata store, so the kernel's clearance issuer makes the CP-019 read; until that issuer lands the service passes `Err(NotIssued)` and every destroy is refused at guard 2. Tests: `guard_2_deny_every_clearance_refusal_cause_with_its_code`, `guard_3_deny_a_found_or_unknown_backup_read_allow_none`. No new INV, CT, OD or error code; clarified in place at 1.0. [PROPOSED] |
<!-- nv-stx:seam-changelog end -->
