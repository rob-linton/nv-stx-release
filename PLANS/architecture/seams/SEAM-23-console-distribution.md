# SEAM-23 Console registry, enrollment channel and package distribution

| Field | Value |
|---|---|
| Seam ID / slug / code | SEAM-23 / console-distribution / CON |
| Version | 1.0 (frozen at M0, 6 November 2026, D20 batch) |
| Status | Frozen at 1.0 (M0, 6 November 2026, D20 batch): [ARCH] items are architecture decisions; [PROPOSED] items are the frozen contract; a decision not yet taken carries its Interim default (§12) |
| Date | 1 November 2026 |
| Guarding skill | `.claude/skills/nv-stx-seam-console-distribution/SKILL.md` |
| nv-stx services and tools involved | **nv-stx-console** (owner and server: headless console registry, device-authorization ceremony, server end of every card's outbound channel, package import/verification/cache, deployment jobs and per-card rollout records; in its PDK role also the PDK console backend serving `/dev/v1`; name [PROPOSED] decision "named by product owner 31 Oct 2026"). **nv-stx-agent** with its built-in management host (client end: enrollment request, key-bound binding and credential records in the host journal, outbound channel dialer, frame verification and dispatch into the node router, upload receipt and independent verification, core upgrade, reconnect reconciliation; its oneshot `nv-stx-updater` unit executes a delivered core upgrade, SEAM-19 §3.6). **nv-stxctl** (card-local `console register/status/renew/revoke/unregister/transfer`, console-authority administration commands). **nv-stx-plugin** and the **PDK MCP adapter** (`tools/pdk-mcp`) (clients of the PDK console: core bootstrap, deploy, `/dev/v1`). **nv-stx-verifier** (independent production admission that registration never replaces; consumer of the registered device association; name [PROPOSED] decision "named by product owner 31 Oct 2026"). **nv-stx-lb**, **nv-stx-storage**, **nv-stx-kms** (receive releases delivered through this seam via the agent; never depend on the console per request; report role readiness the console displays). **Extension host and plugin workers** (packages delivered by this seam; never activated by distribution). Claude Code skills `/nv-dev-core` and the `nv-stx-dev-*` set (scoped automation of enrollment approval and PDK sessions). Third parties: marketplace and enterprise OCI registries (import sources), browsers and the later graphical console (API clients), identity providers behind console login |
| Owning crates | `crates/nv-stx-console-proto/` (`seams-owned = ["SEAM-23"]`; channel frames, sans-I/O channel engine, enrollment, registry, rollout and journal-payload types) |
| Consuming crates/services | `services/nv-stx-console/` (primary implementation), `services/nv-stx-agent/` (proposed path; card side in `src/console/`), `tools/nv-stxctl/`, `tools/nv-stx-plugin/`, `tools/pdk-mcp/`, `crates/nv-stx-package/` (verification used by console precheck and card; crate proposed by SEAM-01 §3, not in the brief §4 layout), `crates/nv-stx-mgmt-api/` (node routes invoked over the channel, `/dev/v1` schemas), `crates/nv-stx-identity/` (key material, fingerprint, credential profile), `crates/nv-stx-auth/` (console sessions, `node.console-delegate`), `crates/nv-stx-telemetry/` (audit kinds `con.*`, trace context), `crates/nv-stx-errors/` (`CON_*` codes), `crates/nv-stx-topology/` (offline-safety reports consumed by rollouts) |
| Machine-readable schemas | `schemas/errors/con.v1.toml`, `con.*` rows in `schemas/telemetry/audit-kinds.v1.toml` (TEL-owned file) |
| Planned schemas (created with the code that first needs them) | `schemas/rpc/console/v1/channel.cddl`, `schemas/rpc/console/v1/frame-types.toml`, `schemas/rpc/console/v1/features.toml`, `schemas/rpc/console/v1/fixtures/` (golden frames), `schemas/openapi/nv-stx-console.v1.openapi.json` (console-authority routes, generated, committed), `schemas/records/con/enrollment.v1.schema.json`, `schemas/records/con/registry.v1.cddl`, `schemas/records/con/host-journal-con.v1.cddl` (payloads of host-journal records `0x8020`, `0x8021` and the CON fields of `0x8023`), `schemas/records/con/rollout-states.v1.json` (state and transition table), `schemas/records/con/action-groups.v1.toml`, `schemas/config/console.v1.schema.json` (all to be created) |
| Architecture sources | MVP §1 (L16-L28, L48-L50), §3 (L80, L170-L189, L197-L206, L212, L218, L240-L256, L262, L274), §4 (L306-L314, L333, L345), §10 (L667, L678, L728), §11 (L776, L793), §12 (L824, L868), §15 (L1015-L1035, L1079-L1081), §16 (L1091), §17 (L1202), §18 (L1337-L1362), §20 (L1418-L1420, L1454, L1532-L1536), §21 (L1556-L1574), §22 (L1607, L1609, L1672, L1674), §23 (L1736-L1756); ADMIN §1.1-§1.3 (L19-L74), §3 (L103), §5.2 (L194-L202), §8 (L254, L259), §9.3 (L295, L305), §9.5 (L326-L346), §10 (L374); DIST (whole document, L1-L155); PDE §1-§8 (L11-L177); MKT intro (L7-L17), §1 (L23-L31), §2 (L65-L66), §3 (L82, L109, L120), §4 (L157, L165), §5 (L182), §9 (L281-L352, L493), §14 (L685), §11 (L513-L547), §13 (L628-L669), §16 (L712-L725), §17 (L741, L751, L772); CPD intro (L7-L29), §1 (L35-L57), §2 (L74-L77), §4 (L160), §6 (L253-L267); PCFG §1 (L11-L17), §3 (L58, L68, L77-L83), §5 (L111), §7 (L197-L213); COV §1 (L27), §2 (L35, L60-L65), §3 (L79-L87), §5 (L136-L148), §7 (L191-L197), §9 (L231); CONF §5.6 (L247), §5.7 (L270), §12 (L421, L425), §15.1 (L619-L621); CHECK §H2 (L64-L66); NVI §2 (NVI-04 L43, NVI-11 L85), §3 (L138), §6 (L166); FPC intro (L9) |

## 1 Purpose and boundary

This seam is the contract between the headless console backend (`nv-stx-console`) and the card's resident core
(`nv-stx-agent` with its built-in management host). It covers how a card with zero plugins registers with exactly one
logical console, how that registration becomes a key-bound management credential, how the card opens and keeps an
authenticated outbound control channel, what travels on that channel and how the card authorizes it, how the
console imports, verifies, caches and fans out signed compiled artifacts, how rollouts are recorded per card, how the
core itself is delivered and upgraded, and how the PDK reuses all of it as a registered console in development
mode. It also fixes what the console stores: management associations and rollout records, never customer data
[ARCH] (DIST §6 L151).

The console is a management-plane controller only. It is not on the S3 path, not a metadata authority, not a
verifier, not a key service and not a publisher signer [ARCH] (DIST §4 L121, L123; MVP §15 L1029; CONF §15.1 L619;
registration is separate from production attestation, ADMIN §1.3 L58).

### 1.1 What crosses the seam

| Item | Producer → consumer | Contract here |
|---|---|---|
| Device-authorization request (node identity, proof-of-possession CSR, nonce, expected console) | nv-stx-agent → nv-stx-console | §3.4 |
| Approval/denial of a pending authorization | console administrator or scoped automation (`/nv-dev-core`) → nv-stx-console | §3.4 |
| Issued management credential, console pin, delegated action set | nv-stx-console → nv-stx-agent | §3.4, §3.5 |
| Binding and consumed-claim records in the host journal (`0x8021`, `0x8020` payloads) | nv-stx-agent (writer) | §3.5 |
| Credential renewal, revocation, key rotation, transfer, unregister | both | §3.6, §3.7 |
| Outbound channel: frames, HELLO, request/response envelopes, events, flow control, reconnect | both | §3.8-§3.14 |
| Card-side authorization of channel requests (binding, generations, action groups, TTL, replay) | nv-stx-agent | §3.12 |
| Console registry (registered devices, observed/desired/effective state, liveness) | nv-stx-console | §3.15 |
| Package sources, import, console verification precheck, artifact cache | nv-stx-console | §3.16 |
| Resumable artifact transfer to a card through the card's upload API | nv-stx-console → nv-stx-agent | §3.17 |
| Deployment jobs, rollout groups, per-card rollout state machine | nv-stx-console | §3.18 |
| Core bootstrap evidence and core upgrade delivery | nv-stx-plugin (bootstrap), nv-stx-console (upgrade) → nv-stx-agent | §3.19 |
| PDK console role, development sessions, `dev.*` frames | nv-stx-console (PDK role) ⇄ nv-stx-agent | §3.20 |
| Restart and reconnect reconciliation | both | §3.21 |
| Console-authority API routes and CLI verbs | nv-stx-console, nv-stxctl, nv-stx-plugin, pdk-mcp | §3.22, §3.23 |

### 1.2 Non-goals (owned by neighbours)

| Topic | Owner |
|---|---|
| Card key generation, `NodeFingerprint` encoding, CSR profile, credential certificate profile, trust anchors, device evidence and admission | SEAM-13 ID |
| Card-side routes (`/v1/system/enrollment-claims`, `/console-bindings`, uploads, installations, upgrades, operations), route registry, `channel_delegable` flags, `/dev/v1` schemas and `DevBinding`/`DebugGrant` shapes, development-mode remote projection | SEAM-17 MGT |
| Artifact container `.nvx`, manifest core, signature envelope, trust policy, verification order and `DEP_*` codes, core-only package, installation store, core-upgrade mechanics, host journal framing, development-mode state machine | SEAM-19 DEP |
| Package manifest `extension` section, hooks, `PackageVerifier`, tenant installation, bucket bindings, plugin-change warning text | SEAM-16 EXT |
| Console administrator authentication, audiences, `node.console-delegate` role semantics | SEAM-14 AUZ |
| `console.api` listener, port, TLS policy, pre-authentication budget classes, egress registry entries E-01, E-17, E-18, dev-card address mapping | SEAM-12 NET |
| Offline-safety and surviving-capacity evaluation used by rollout groups | SEAM-11 TOP |
| Error envelope, kinds, retry classes, idempotency-key format | SEAM-20 ERR |
| Audit envelope, stream assignment, trace context propagation rules | SEAM-18 TEL |
| ID encodings and the ID kind registry | SEAM-02 DM |
| Cluster desired state (tenants, namespaces, keys, policies) and CP-023 cluster rollout | SEAM-17 MGT, SEAM-11 TOP |
| Platform software ownership and the compatibility matrix rows the console may display | SEAM-26 NVP |
| `PlatformLifecycleAdapter` towards an existing DPF/fleet controller (readiness/drain exposure, never editing the controller's objects) (NVI §2 NVI-04 L43) | SEAM-26 NVP, SEAM-19 DEP |
| Console clients' subscriptions to the reliable 1 Hz state and the direct rack-local 30 Hz streams (MVP §12 L824; §18 L1313-L1315) | SEAM-18 TEL |
| Rendering of plugin configuration forms from declarative descriptors (PCFG §1 L11; MKT §9 L322) | SEAM-17 MGT, SEAM-16 EXT |

### 1.3 Picture

```mermaid
flowchart LR
  subgraph WS[Workstation or approved management infrastructure]
    BR[Browser / later graphical console]
    CTL[nv-stxctl console-authority commands]
    PLG[nv-stx-plugin] --- MCP[tools/pdk-mcp]
    CON[nv-stx-console<br/>role = production or pdk<br/>registry, ceremony, jobs, cache]
    ST[(console store C1<br/>associations + rollout records)]
    CON --- ST
  end
  REG[(Marketplace / enterprise OCI registry)] -->|E-17/E-18 import by digest| CON
  BR & CTL -->|HTTPS, authority_scope=console| CON
  PLG & MCP -->|/dev/v1 PDK role| CON
  subgraph CARD[BlueField card]
    AG[nv-stx-agent<br/>built-in management host]
    J[(host journal<br/>0x8020 claims, 0x8021 binding)]
    AG --- J
    AG --> LB[nv-stx-lb] & STO[nv-stx-storage] & KM[nv-stx-kms]
  end
  AG -->|E-01 outbound mTLS channel<br/>nvcc/1 frames over h2| CON
  AG -.->|pre-auth: device authorization| CON
  OP[Operator: sudo nv-stxctl console register] --> AG
  SSH[Authenticated SSH / fleet bootstrap<br/>core absent or core down] -.-> CARD
  VER[nv-stx-verifier] -.->|independent admission,<br/>never via registration| AG
```

### 1.4 Terms

| Term | Meaning |
|---|---|
| Console authority | The API served by `nv-stx-console`, advertising its own distinct authority scope [ARCH] (ADMIN §1.3 L68; DIST §6 L147); wire value `console` [PROPOSED] (SEAM-17 OD-MGT-12, OD-CON-05); distinct from node and cluster authority |
| Console identity | The logical identity all HA replicas of one console share: TLS server identity, `ConsoleId`, device-management CA and desired-state signing key [ARCH] shared identity (ADMIN §1.3 L68; DIST §3 L96); key set [PROPOSED] |
| Role | `production` or `pdk`; same binary and contracts, the PDK role additionally serves `/dev/v1` [ARCH] PDK is a console built from the production contracts (PDE §4 L72); role flag [PROPOSED] |
| Binding | The card-side record of its one management relationship with a console (`cb_…`, SEAM-17) [ARCH] (ADMIN §1.3 L62) |
| Registered device | The console-side record of one card, keyed by the card's `NodeId` [ARCH] record exists (ADMIN §1.3 L64); key choice [PROPOSED] |
| Channel | The card-initiated, mutually authenticated connection to `/v1/system/registered-devices/{device_id}/channel` [ARCH] (ADMIN §1.3 L65; DIST §6 L148) |
| Action group | A named set of node operations a binding may invoke over the channel [PROPOSED] (§3.5.3) |
| Rollout state | Per-card state of one deployment job item [ARCH] states (ADMIN §1.3 L66; DIST §5 L138) |
| `S` | `/v1/system` (notation only) [ARCH] (ADMIN §9.1 L269; COV §1 L27) |

### 1.5 End-to-end delivery pipeline

[ARCH] The default flow is: Rust crate/workspace → build/test (production signs; explicit development may stay
unsigned) → marketplace or enterprise registry → console backend download, verification and bounded artifact cache →
authenticated per-card transfer through built-in core APIs → independent card verification and staging → authorized
installation/activation → tenant installation and bucket bindings where applicable (DIST §4 L103-L110). The package
lifecycle order continues: tenant administrator installs a pinned release inactive → bucket owner enables the binding
→ scoped execution → update/drain/disable/revoke/uninstall (MKT §13 L640). Card registration, physical artifact
placement, tenant installation and bucket activation are four separate steps (FPC intro L9; MVP §23 L1744). This seam
owns the arrows from "registry" to "independent card verification and staging" plus the per-card rollout record of
"authorized installation/activation"; everything after staging is executed by node routes (SEAM-17) and tenant or
bucket authorities (SEAM-16).

## 2 Parties and responsibilities

| Party | Role | Must | Must not |
|---|---|---|---|
| `nv-stx-console` (`services/nv-stx-console/`; name [PROPOSED] decision "named by product owner 31 Oct 2026") | Owner and server of the console side | Download exact compiled releases by digest, verify, cache and fan out to registered cards through the core package APIs [ARCH] (MVP §15 L1033; DIST §4 L113); hold registry credentials instead of the browser [ARCH] (DIST §4 L113); create durable deployment jobs and revalidate targets/permissions at each action [ARCH] (DIST §4 L113); record immutable device identity, binding generation, observed capabilities, last contact and per-card desired/effective state [ARCH] (ADMIN §1.3 L64); authenticate its administrators through its own `/v1/auth/sessions` [ARCH] (ADMIN §1.3 L58); keep an unreachable card stale/unreachable [ARCH] (ADMIN §1.3 L64); run on approved management infrastructure [ARCH] (DIST §4 L113) | Store customer objects, a tenant authorization ledger or a copy of TiKV data, or poll the storage database [ARCH] (DIST §6 L151; MVP §15 L1029); mint publisher signatures or override card checks [ARCH] (ADMIN §1.3 L72; DIST §2 L37); activate a bucket or widen authority [ARCH] (MVP §15 L1035); carry shell commands [ARCH] (ADMIN §1.3 L65); enable or disable development mode [ARCH] (ADMIN §9.5 L332); receive customer plaintext, data keys or signing authority [ARCH] (CONF §15.1 L619); forward an arbitrary vendor API [ARCH] (NVI §3 L138) |
| `nv-stx-agent` + built-in management host (`services/nv-stx-agent/`, proposed path) | Client end; enforcer on the card | Generate the management key locally and keep it on the card [ARCH] (MVP §15 L1017; ADMIN §1.3 L68); authenticate the console TLS endpoint against configured expected trust before pairing [ARCH] (ADMIN §1.3 L68; DIST §3 L83); persist binding and credential generation before reporting success [ARCH] (DIST §3 L87); initiate the channel [ARCH] (DIST §4 L115); independently verify every artifact under its own mode-bound policy [ARCH] (DIST §4 L121; ADMIN §1.3 L72); reject cross-card replay, expired/revoked credentials and cluster operations masquerading as local maintenance [ARCH] (DIST §4 L115); preserve identity, binding, mode/revocation history and operation IDs across restart [ARCH] (DIST §2.1 L59) | Open a console connection when unenrolled [ARCH] (ADMIN §1.3 L74); forward node-local passwords [ARCH] (MVP §15 L1023); accept development-mode changes from the channel [ARCH] (ADMIN §9.5 L332); reset to unclaimed on console loss [ARCH] (MVP §15 L1025); approve its own attestation [ARCH] (MVP §3 L170); run a registry client, compiler or permanent deployment worker for delivery [ARCH] (MVP §15 L1035) |
| `nv-stx-updater` (oneshot `nv-stx-updater.path`/`.service` running `nv-stx-helper core-update`; SEAM-19 §3.2, §3.5, §3.6, §3.18) | Card-side executor of a delivered core upgrade (§3.19) | Run only after nv-stx-agent has accepted `S/upgrades/{id}/start` and persisted the authorizing journal record [ARCH] lazily launched trusted host updater that persists its journal (ADMIN §1.1 L38); journal-before-queue order [PROPOSED] (SEAM-19 §3.6); the device rollout reaches `Active` only from the loaded digest reported by the restarted agent after it reconnects (HELLO `loaded_core`, then `S/upgrades/{id}`) [ARCH] (ADMIN §1.1 L38; DIST §2.2 L71) | Be triggered directly by any console frame; the only path is the agent's `S/upgrades` operation [PROPOSED]; report an upload, restart or lost connection as successful activation [ARCH] (ADMIN §1.1 L38) |
| `nv-stxctl` (`tools/nv-stxctl/`) | Card-local registration CLI; remote CLI for console authority | Run `console register --url …` locally with protected input for unattended grants [ARCH] (MVP §15 L1020; DIST §3 L90); call only published operations [ARCH] (ADMIN §1.3 L58) | Take secrets as command-line arguments [ARCH] (DIST §3 L90; MVP §10 L678); offer an insecure TLS bypass [ARCH] (DIST §3 L83) |
| `nv-stx-plugin` (`tools/nv-stx-plugin/`) | PDK CLI: core bootstrap/update, build/pack/deploy, sessions | Bootstrap an absent core only through authorized SSH/SFTP or fleet provisioning and verify it with the normal trust policy [ARCH] (DIST §2.2 L69; PDE §2 L27); deploy afterwards only through the registered console channel [ARCH] (PDE §2 L27; MKT §11 L517) | Replace a package through SSH [ARCH] (PDE §2 L27); enable development mode [ARCH] (PDE §3 L56); invent enrollment success when an interface is missing [ARCH] (DIST §3 L94) |
| PDK MCP adapter (`tools/pdk-mcp/`, proposed path) | Thin agent adapter | Use the documented MCP mechanism over the common PDK console API, stdio or authenticated local connection [ARCH] (PDE §4 L74; PDE §8 L177) | Hold a private API or control plane [ARCH] (PDE §4 L97) |
| Claude Code skills (`/nv-dev-core`, `nv-stx-dev-*`) | Scoped automation | Approve only the matching device authorization after comparing identity, fingerprint, request nonce and console obtained over trusted SSH; reuse matching bindings; stop on mismatch or another owner [ARCH] (ADMIN §1.3 L70; DIST §3 L92); report `NOT_AVAILABLE` when interfaces are missing [ARCH] (DIST §3 L94) | Approve all pending requests, export the card key, reset another owner or bypass TLS/SSH host-key checks [ARCH] (DIST §3 L92; ADMIN §9.5 L334) |
| `nv-stx-verifier` (`services/nv-stx-verifier/`; name [PROPOSED] decision "named by product owner 31 Oct 2026") | Independent admission authority | Validate device association and service-key ownership against enrolled inventory and authenticated management channels [ARCH] (MVP §3 L274); issue the fresh admission that production readiness and development exit require [ARCH] (MVP §15 L1023; DIST §2.1 L65) | Treat a console registration as admission [ARCH] (DIST §3 L88; COV §2 L35) |
| `nv-stx-lb`, `nv-stx-storage` | Run releases delivered through this seam | Keep serving admitted work during console loss subject to leases [ARCH] (MVP §3 L80; DIST §4 L123) | Make any S3 request wait on the console or a marketplace [ARCH] (DIST §4 L123; MKT §13 L628) |
| `nv-stx-kms` | KMS releases delivered through this seam on dedicated cards | Register its site/rack/server/power identity through the same card enrollment and keep key administration separate from storage/platform operations, so console device administration never confers key administration [ARCH] (MVP §10 L667) | Expose recovery secrets in console responses [ARCH] (MVP §10 L678); depend on the console for recovery [ARCH] (MVP §10 L678) |
| Extension host and plugin workers | Packages staged by distribution | Execute only after separate installation/activation [ARCH] (ADMIN §5.2 L200) | Be activated, bucket-enabled or granted authority by distribution [ARCH] (MVP §15 L1035; CPD §2 L74) |
| CP-023 provider (cluster authority) | Coordinated cluster rollout and cluster desired state | Add coordinated cluster rollout at cluster authority [ARCH] (ADMIN §9.3 L305) | Be required for console registration or core upgrade [ARCH] (ADMIN §1.1 L38) |
| Marketplace / enterprise OCI registry (third party) | Import source | Serve immutable releases by digest, mirrors and offline export [ARCH] (MKT §13 L628) | Be reachable from cards [ARCH] (MVP §15 L1033; DIST §4 L117) |
| Browser / later graphical console (third party / M4) | API client | Control jobs and display status [ARCH] (MVP §15 L1033) | Hold registry credentials or private endpoints [ARCH] (DIST §4 L113; MVP §15 L1029); run plugin JavaScript in the console origin [ARCH] (MKT §9 L322) |
| Existing DPF, network or fleet controller (third party, optional) | Lifecycle owner where deployed | Receive readiness/drain information through the platform adapter (SEAM-26) [ARCH] (NVI §2 NVI-04 L43) | Be overridden or raced by console jobs [ARCH] (MVP §3 L212); be a dependency of bare-package install or empty-host recovery [ARCH] (NVI §2 NVI-04 L43) |
| TiKV/PD (third party) | None in this seam | — | Be read or written by the console [ARCH] (MVP §15 L1029; DIST §6 L151) |
| HAProxy (third party) | None in this seam | — | Carry the channel or console traffic [PROPOSED] (SEAM-12 places `console.api` on the management plane) |

## 3 Contract

### 3.1 Console process, roles and authority

[ARCH] M1 includes the minimal headless console control/distributor service and CLI; the graphical console and
public marketplace are later consumers of the same APIs; neither the marketplace nor the console is an empty-host
boot dependency (ADMIN §1.3 L58; MVP §15 L1035; DIST §6 L153; COV §5 L144). The backend runs on approved management
infrastructure, not inside each card's core (DIST §4 L113). One logical console authority owns a card's binding;
HA replicas share that identity (DIST §3 L96; ADMIN §1.3 L68). The PDK console backend is built from the production
enrollment/channel/package contracts and may run on the workstation or approved management infrastructure
(PDE §4 L72); it implements the console role with development extensions available only for an enrolled card in
locally enabled development mode (PDE §1 L15).

[PROPOSED] One binary, `nv-stx-console`, with a configured role:

| Property | `role = production` | `role = pdk` |
|---|---|---|
| Console routes (§3.22) | yes | yes |
| `/dev/v1` (schemas SEAM-17) | not served (`404`) | served |
| Accepts unsigned artifacts into its cache | no (`CON_UNSIGNED_REJECTED`) | yes, visibility `development` (§3.16.4) |
| Default delegated action groups requested at approval | `standard` (§3.5.3) | `standard` + `dev` |
| Typical host | approved management infrastructure: the off-card `mgmt-host`, x86_64 Linux (operator decision, 1 November 2026 (D29 (4)); OD-CON-07) | developer workstation (x86_64 or aarch64) or the same infrastructure |
| Store | §3.24 | §3.24 plus PDK sessions, builds, diagnostic artifacts [ARCH] (PDE §4 L72) |
| Listener | `console.api` (SEAM-12 code `0x0050`, TLS 1.3, `h2`/`http/1.1`) | `console.api` plus `console.pdk.local` (`0x0051`, stdio or `AF_UNIX`) for the MCP adapter [ARCH] stdio or authenticated local connection (PDE §4 L74) |

Console identity material [PROPOSED] (custody OD-CON-13):

| Key | Purpose | Distributed to cards as |
|---|---|---|
| Console TLS server key/certificate | `console.api` server identity; SAN = `console_identity` (DNS name or URI) | Pin in the binding: CA trust + identity + optional SPKI SHA-256 (SEAM-13 §3.6 `console_pin`) |
| Device-management CA key | Signs management credentials (SEAM-13 profile) and, as COSE_Sign1, unattended `EnrollmentGrant`s (SEAM-13 §3.6 rule 7; OD-ID-10, OD-CON-15; §3.4.5) | CA certificate returned at redeem; used only by the console to verify channel clients and the grants presented at create |
| Desired-state signing key (Ed25519 or ECDSA P-256 via `aws-lc-rs`) | COSE_Sign1 over desired-state receipts and transfer authorizations (§3.7, §3.15.3) | SPKI returned at redeem and pinned in the binding record |

These keys are not publisher signing keys, not marketplace roots, not cluster identity roots and not KMS roots
[ARCH] separation of console deployment credential from publisher signing (DIST §4 L121) and of marketplace,
license and KMS roots (MKT §13 L669); separation from the cluster identity root [PROPOSED] (SEAM-13 §3.4).
The console records the actual algorithm of every issued credential certificate and desired-state/transfer signature
in the registry record and audit (`alg` fields of §3.4.4 and §3.15.3) [ARCH] record actual algorithms for
certificates and signatures; a PQC-capable KMS does not make them post-quantum (MKT §14 L685).

### 3.2 Crate layout and module ownership

```text
crates/nv-stx-console-proto/        L1, #![forbid(unsafe_code)], portable, no I/O, no async runtime (SEAM-01)
  Cargo.toml                        [package.metadata.nv-stx] seams-owned = ["SEAM-23"]
                                    seams-consumed = ["SEAM-02","SEAM-13","SEAM-17","SEAM-18","SEAM-19","SEAM-20"]
  src/lib.rs                        pub const SEAM_VERSION: &str = "0.1";
  src/frame.rs                      nvcc/1 header codec, FrameType, flags, limits (§3.9)
  src/cbor.rs                       deterministic CBOR helpers, crit-key rule (§3.9.3)
  src/hello.rs                      Hello, HelloAck, FeatureSet, ChannelLimits (§3.10)
  src/envelope.rs                   ChannelRequest, ChannelResponse, ChannelOp, BodyDescriptor (§3.11)
  src/event.rs                      CardEvent, card-originated ops (§3.13)
  src/engine.rs                     sans-I/O ChannelEngine: bytes in, frames/actions out, timers by caller (§3.14)
  src/enroll.rs                     device-authorization request/response/approve/redeem DTOs (§3.4)
  src/binding.rs                    host-journal payloads 0x8020/0x8021 (CDDL codecs) (§3.5)
  src/action_groups.rs              ActionGroup enum and route-tag mapping (§3.5.3)
  src/registry.rs                   RegisteredDevice, DeviceObserved, DeviceDesiredState (§3.15)
  src/import.rs                     PackageSource, ImportRequest, CacheEntry (§3.16)
  src/rollout.rs                    DeploymentJob, RolloutState, pure transition function (§3.18)
  src/api.rs                        console-route DTOs for OpenAPI generation (§3.22)
services/nv-stx-console/            L7 binary (SEAM-01: runtime, console-proto, package, mgmt-api incl. dev, auth (own broker instance, SEAM-14), identity, net, telemetry, config)
  src/store/        ConsoleStore trait + journal-backed implementation (§3.24)
  src/auth/         console sessions (AUZ semantics)
  src/enroll/       ceremony, budgets, credential issuance
  src/channel/      per-device session actor around ChannelEngine; lease per device (§3.14.5)
  src/registry/     devices, groups, desired state, liveness
  src/import/       OCI/ORAS client by digest, offline upload, precheck, cache
  src/jobs/         deployment jobs, rollout scheduler, offline-safety client
  src/reconcile/    desired → node operations driver; restart reconciliation (§3.21)
  src/pdk/          role = pdk: /dev/v1 hosting, sessions, bootstrap records (§3.20)
services/nv-stx-agent/src/console/  card side (enroll client, channel dialer, frame authorization, renew/rotate)
tools/nv-stxctl/src/console/        CLI verbs (§3.23)
```

[PROPOSED] Layer note for SEAM-01: `nv-stx-console-proto` needs the same-layer edge `nv-stx-console-proto →
nv-stx-mgmt-api` (shared `ResourceMeta`, `OperationView`, problem document types) and `→ nv-stx-telemetry`
(`TraceContext`); both are L1 (OD-CON-20). The channel engine is sans-I/O so the crate stays L1; the agent and the
console each wrap it with `tokio`/`rustls` in their own L7 code.

Seam tags [PROPOSED]: every enforcement point carries `// SEAM-23 INV-CON-NN: <reason>`; the agent's frame
authorization (§3.12) and the console's credential checks (§3.10.3) are the main sites.

### 3.3 Identifiers and generations

Existing neighbour-owned types used unchanged [PROPOSED] reuse (SEAM-02 §3.2): `NodeId` (`nd`), `OperationId` (`op`), `PrincipalId`
(`pr`), `CredentialId` (`cr`), `RequestId` (`rq`). IDs owned by SEAM-17 and recorded in the SEAM-02 registry
(SEAM-02 §3.2; OD-MGT-18, OD-DM-20): `ConsoleBindingId` (`cb`, 0x001A), `EnrollmentClaimId` (`nc`, 0x001B) and
`DebugGrantId` (`db`, 0x001E), issued on the card, and `DevSessionId` (`ds`, 0x001D), issued by this console in its
PDK role at `POST /dev/v1/sessions` (§3.20.1; PDE §4 L78). Core upgrades have no ID kind of their own: they are
identified by `upgrade_id: OperationId` (`op`, SEAM-02 0x0017), the ID of the SEAM-19 `CoreUpgrade` record (SEAM-17
§3.15, SEAM-19 §3.18, OD-MGT-18), in the `S/upgrades/{upgrade_id}` routes, in `EVENT` `CoreRestartImminent` (§3.13)
and in §3.19; SEAM-02's former `ug` row 0x001C is retired. Every artifact upload session, including `artifact_kind = core`, is a
`PackageUploadId` (`pu`, SEAM-16 0x004E); there is no `ul` kind (ADMIN §1.1 L38 reuses the upload machinery).
`EnrollmentGrantId` (`eg`, 0x00E8) is SEAM-13's kind, and this console issues it (§3.4.5). [PROPOSED] The console
links no kernel (SEAM-01 §3.6), so it draws the bytes of every ID it issues itself, under the SEAM-02 OD-DM-17
allowlist (SEAM-01 `[mint.kinds]`): the CON kinds below; `RequestId` for each console-authority `/v1` or `/dev/v1`
request it receives and each `ChannelRequest` it originates (§3.11.1 key 1; [ARCH] request ID, ADMIN §1.3 L65,
ADMIN §3 L102); `OperationId` for console-side operations (§3.22, §3.24; [ARCH] ADMIN §3 L101); `DevSessionId`
(PDK role); and `EnrollmentGrantId`.

[PROPOSED] ID kinds in the CON range `0x00C0-0x00CF`, recorded in the SEAM-02 registry (SEAM-02 §3.2, OD-DM-20;
OD-CON-19). Two-letter prefixes are unique across that registry:

| Code | Prefix | Rust type | Entity | Issued by |
|---|---|---|---|---|
| 0x00C0 | `cs` | `ConsoleId` | One logical console authority (shared by its HA replicas) | Console at first initialization |
| 0x00C1 | `dz` | `DeviceAuthorizationId` | One device-authorization ceremony | Console |
| 0x00C2 | `dj` | `DeploymentJobId` | One deployment job | Console |
| 0x00C3 | `gp` | `DeviceGroupId` | Operator-defined device group | Console |
| 0x00C4 | `po` | `PackageSourceId` | Configured import source (`po`, not `ps`: `ps` is SEAM-16 0x004B `ProviderSelectionId`) | Console |
| 0x00C5 | `cn` | `ChannelSessionId` | One channel session (one TLS connection after HELLO) | Console at HELLO_ACK |
| 0x00C6 | `ta` | `TransferAuthorizationId` | One owner-issued transfer authorization | Console |

`device_id` in console routes is the card's `NodeId` text form [PROPOSED]: the console never mints a second card
identity, and a purged card that re-activates gets a new `NodeId` and is a new device (SEAM-19 §3.16 purge row).

Generations (types declared in SEAM-02 §3.8 `nv-stx-types`; semantics with the owner named in each row):

| Generation | Type | Scope | Advances when | Held by |
|---|---|---|---|---|
| `ConsoleBindingGeneration` | `NonZeroU64` (SEAM-02 §3.8 type; semantics CON, requested by ID) | one card's binding lineage | first bind (1), transfer, re-bind after removal; (0.6) each new binding (`console_pairing` or `transfer`) takes the card's reservation, its console-binding floor + 1, which the console accepts or refuses (§3.4.2; OD-CON-29); a re-authorization keeps it | agent journal; console registry |
| `CredentialGeneration` | `NonZeroU64` (SEAM-02 §3.8) | management credential within a binding | issue, renewal, re-authorization, revocation | agent; console |
| `KeyEpoch` | `NonZeroU64` (SEAM-02 §3.8 type; semantics ID) | card `MK` | key rotation | agent; console; verifier |
| `DevelopmentEpoch` | SEAM-02 §3.8 `Generation` (`NonZeroU64`; 1 = never entered, SEAM-19 §3.21) | card mode | every enable and disable (SEAM-19 §3.21) | agent; reported in HELLO key 13 and pinned in sessions |
| `delegation_revision` | `u64` [PROPOSED] | delegated action set of one binding | narrowing or widening the effective action set | agent; console |
| `DesiredStateRevision` | `u64` [PROPOSED] | one registered device's desired state | each accepted `PUT …/desired-state` or job write | console |
| `JobRevision` | `u64` [PROPOSED] | one deployment job | every job state or per-device change | console |
| Console store sequence | `u64` [PROPOSED] | console store (audit stream C1, SEAM-18) | every committed batch | console |

"Authorization generation" in DIST §4 L115 is [PROPOSED] the triple `(binding_generation, credential_generation,
delegation_revision)`; every channel request carries all three (§3.11).

The architecture names the development-mode counter three ways: "mode epoch" / "development epoch" (DIST §2.1 L51,
L55; ADMIN §9.5 L332, L336; PCFG §3 L58), "mode and transition generation" (PDE §3 L60) and "mode generation"
(PDE §4 L76; PDE §6 L133). [PROPOSED] (OD-CON-24) These are one value: on every wire, record and session pin of this
seam it is the field `development_epoch` of type `DevelopmentEpoch` (SEAM-02 `Generation`, `NonZeroU64`, first
value 1, monotonic, persisted in the SEAM-19 mode record `0x8050`); "mode generation" in PDE text maps to it.

### 3.4 Enrollment: the device-authorization ceremony

[ARCH] After installing/enabling the core and logging into the card the operator runs
`sudo nv-stxctl console register --url https://console.example.com`; it needs no plugin, TiKV, data disk, SDK or
marketplace (DIST §3 L80-L83; MVP §15 L1020). The command authenticates the expected console TLS identity, creates a
short-lived node-bound request and displays a verification URL, user code, console identity and card fingerprint
(MVP §15 L1023; DIST §3 L86). An authorized console infrastructure administrator approves in a browser, or
authorized automation uses the item `/approve` API after checking the matching device identity (DIST §3 L86). The
interaction follows the OAuth device authorization pattern (RFC 8628) where selected; device registration and CSR
binding are nv-stx extensions (DIST §3 L86). The single-use authorization is consumed atomically under bounded
retries and expiry; the console issues a scoped credential bound to the card key; the card persists the binding and
credential generation before reporting success; interrupted exchanges reconcile by request identity without
duplicate registration or claim reset (DIST §3 L87; MVP §15 L1023). Code knowledge alone cannot claim a node; the
device-bound proof and polling credential stay distinct from the displayed code (ADMIN §1.3 L63).

[PROPOSED] (OD-CON-04) The ceremony is RFC 8628 shaped with these nv-stx extensions: CSR proof of possession,
request nonce, expected-console check on both sides, fingerprint confirmation at approval, `/redeem` as the token
endpoint analogue, and atomic single use with idempotent re-delivery to the same proof.

#### 3.4.1 Sequence

```mermaid
sequenceDiagram
  participant O as Operator (sudo on card)
  participant X as nv-stxctl
  participant A as nv-stx-agent
  participant C as nv-stx-console
  participant D as Console admin or /nv-dev-core
  O->>X: console register --url URL [--ca-file F] [--expect-console-spki H] [--allow G] [--authorization-fd N]
  X->>A: POST /v1/system/console-bindings {console_url, expected_trust, requested_groups, channel_enabled} + Idempotency-Key (SEAM-17 §3.17.2)
  A->>A: (0.6) read binding_floor, reserve g = binding_floor + 1, or refuse with nothing journalled (DM_GENERATION_OVERFLOW, ID_REVOCATION_FEED_STALE, CON_CLAMP_MAP_FULL)
  A->>A: journal batch: ConsoleBinding (pending, 0.6 with g, binding_floor and clamp map) 0x8021 + EnrollmentClaim (console_pairing) 0x8023 + Operation + audit; fdatasync
  A->>C: TLS 1.3 to URL; verify server cert against pin (no 0-RTT, no insecure bypass)
  A->>C: POST /v1/system/device-authorizations {node_id, key_epoch, csr(MK), request_nonce, binding_floor, expected_console_identity, fingerprint, requested_actions, claim_ref, request_id}
  C->>C: budgets (§3.4.6); verify CSR signature, SAN and the floor digest; accept exactly g or refuse (CON_OWNER_CONFLICT, binding_floor = u64::MAX included); store Pending (TTL 15 min)
  C-->>A: 201 {dz id, user_code, verification_uri, expires_in, interval, device_code, console_id, console_identity, binding_generation = g}
  A-->>X: operation pending + display fields (device_code withheld)
  X-->>O: verification URL, user code, console identity, card fingerprint
  D->>C: GET /v1/system/device-authorizations?user_code=XXXX-XXXX
  D->>C: POST /{dz}/approve {expected_fingerprint, [expected_request_nonce_sha256], delegated_actions}
  C->>C: check fingerprint, ownership, actions ⊆ requested; Approved
  loop every interval (slow_down adds 5 s)
    A->>C: POST /{dz}/redeem {device_code, poll_seq, pop_sig(MK)}
    C-->>A: authorization_pending | slow_down | denied | expired
  end
  C->>C: atomically: consume dz, issue credential (gen 1), create RegisteredDevice, audit con.card.registered
  C-->>A: 200 {binding params, credential chain, CA cert, desired-state key}
  A->>A: one journal batch: ConsoleBinding 0x8021 pending → active + ConsumedClaim 0x8020 + IdentityFloors 0x8013 + audit; fdatasync
  A-->>X: operation succeeded (binding id, binding_generation, credential_generation)
  A->>C: open channel (§3.10), HELLO
```

(0.6) [PROPOSED] **The reservation comes before the pending batch** (OD-CON-29; SEAM-13 0.32 §3.16 "The
`ConsoleBinding` subject", rule 1, which this seam cites and does not restate). A create whose claim makes a new
binding (`console_pairing` here; `transfer` in §3.7.1 and §3.7.2) reserves its generation on the card: the card reads
its console-binding floor (`binding_floor`, §3.4.2), fixes g = `binding_floor` + 1 and writes g, the floor and the
clamp map (§3.5.1 keys 6, 22 and 23) into the pending `0x8021` of the batch above. That batch is durable before the
create leaves the card, so no console ever sees a g the card's floor does not count. A re-authorization reserves
nothing (§3.6.3). Before that batch, the local route (SEAM-17 §3.17.2's register and transfer routes) refuses
synchronously, in this order, with nothing journalled and nothing sent:
1. `binding_floor` = `u64::MAX`: SEAM-02's `DM_GENERATION_OVERFLOW` (there is no g). This is the card's local answer
   only; a console that receives such a create answers `CON_OWNER_CONFLICT`, never a server-fault code (§3.4.2);
2. after a restart, before the first verified revocation-feed snapshot (SEAM-13 §3.3 item 8): SEAM-13's
   `ID_REVOCATION_FEED_STALE`, except on a card with no feed at all (SEAM-13 §3.16 rule 2's fourth state);
3. the clamp map this reservation must write would hold more than 64 entries after settled entries are pruned
   (§3.5.1; a map of exactly 64 that this reservation does not grow still succeeds): `CON_CLAMP_MAP_FULL` (§6.1).

[PROPOSED] (#1103, lane nv-stx3) **§3.4.1 / §3.5.1, interim register.** POST `/v1/system/console-bindings` writes the pending 0x8021 (key 6 = floor + 1,
key 22 = floor, key 23 = the cumulative clamp map), the 0x8023 claim (kind 1 `console_pairing`, rev 1) and the J1
audit event in ONE `fdatasync`ed `append_batch`, then answers 202 (INV-CON-07).
- The binding floor is the max key 6 over the 0x8021 records in the journal. An undecodable 0x8021 fails the open
  closed.
- A floor of u64::MAX is refused with `DM_GENERATION_OVERFLOW`.
- A persist that ends with the outcome unknown (Io) still raises the in-memory floor to g, so g is never reused.

[PROPOSED] (#1153, lane nv-stx3) **SEAM-23 §3.4.1, §3.5.1 and SEAM-17 §3.17.1/§3.17.3:** "+ IdentityFloors 0x8013" becomes "0x8013 when a field changes" (nv-stx7 ACK).

#### 3.4.2 Create request (card → console, pre-authentication)

`POST /v1/system/device-authorizations` on `console.api`, no session, no client certificate required, JSON
(`schemas/records/con/enrollment.v1.schema.json`) [PROPOSED]:

| Field | Type | Size / unit | Rule |
|---|---|---|---|
| `schema` | string | const `nv-stx.device-authorization-request.v1` | unknown major ⇒ `CON_SCHEMA_UNSUPPORTED` |
| `request_id` | `RequestId` text | 16 B | idempotency of create: same `request_id` + same CSR ⇒ same response while pending |
| `node_id` | `NodeId` text | 16 B | equals the CSR SAN node (SEAM-13 §3.6) |
| `key_epoch` | u64 | | current `KeyEpoch` |
| `csr_der_b64` | base64 | ≤ 4 KiB decoded | PKCS#10 signed by `MK`; SAN URI `nvstx://mgmt/node/<node_id>`; extension carries SHA-256 of `request_nonce` [ARCH] proof of possession (MVP §15 L1023). (0.6) [PROPOSED] (OD-CON-29; SEAM-13 0.32 §3.6 `csr` row) the extension carries instead the one digest SHA-256(`"nv-stx/con/enroll-request/v1"` ‖ 0x00 ‖ `request_nonce`(32) ‖ be64(`binding_floor`)), so the `MK` proof covers the floor too; the console recomputes it from the body's `request_nonce_b64` and `binding_floor`, and a mismatch ⇒ `ID_KEY_POSSESSION_FAILED` |
| `request_nonce_b64` | base64 | 32 B | fresh per request [ARCH] fresh request (MVP §15 L1023; ADMIN §1.3 L63) |
| `binding_floor` | u64 | | (0.6) [PROPOSED] (OD-CON-29) the card's console-binding floor (SEAM-13 0.32 §3.6 `binding_floor` row and §3.16 "The `ConsoleBinding` subject"), 0 if the card never held a binding. It is read before this request's own reservation and stored with it (§3.5.1 key 22); every send of the request, a retry with the same `request_id` or a resume after a restart, carries the stored value, never a re-read one. A new binding's generation is derived, g = `binding_floor` + 1; there is no generation field. Covered by the `MK` proof through the `csr_der_b64` digest. A re-authorization carries the field and reserves nothing |
| `fingerprint` | string | `nvfp1:` display form (SEAM-13 §3.5) | console recomputes from `node_id` and CSR key; mismatch ⇒ `CON_FINGERPRINT_MISMATCH` |
| `expected_console_identity` | string | ≤ 253 B | must equal this console's identity, else `CON_WRONG_CONSOLE` [ARCH] reject wrong-console (ADMIN §1.3 L68) |
| `requested_actions` | array of `ActionGroup` | ≤ 16 | card-side ceiling chosen locally (§3.5.3): the `requested_groups` of the SEAM-17 §3.17.2 register body, stored as key 12 of the pending `0x8021` record |
| `claim_ref` | `EnrollmentClaimId` text | 16 B | card-side reconciliation handle |
| `device_hint` | object `{psid, model, serial?}` | each ≤ 64 B | display only; never an admission claim (SEAM-13 §3.6) |
| `agent` | object `{version, loaded_core_digest, mode, development_epoch}` | | display only; the `dev` group may be delegated whatever the mode at registration because it is effective only while the card reports mode `Development` (§3.5.3), so registration may precede or follow local enablement (§3.20.2) |
| `prior_binding` | `? {console_id, console_identity, binding_generation}` | | required for claim kinds `transfer` and `reauthorization`, absent for `console_pairing`; (0.6) on a transfer the new binding takes the card's reservation g (below), never `prior + 1` (OD-CON-29); a missing or inconsistent value ⇒ `CON_OWNER_CONFLICT` |
| `enrollment_grant` | string (COSE_Sign1, base64) | ≤ 4 KiB | optional unattended grant (§3.4.5) |
| `transfer_authorization` | string (COSE_Sign1, base64) | ≤ 4 KiB | optional (§3.7.2) |

Response `201 Created`:

| Field | Type | Rule |
|---|---|---|
| `device_authorization_id` | `DeviceAuthorizationId` text | |
| `user_code` | string `XXXX-XXXX` | 8 characters from `BCDFGHJKLMNPQRSTVWXZ` (RFC 8628 §6.1 style, ≈34.6 bits) [PROPOSED] |
| `verification_uri`, `verification_uri_complete` | URL | on this console's origin |
| `expires_in` | u32 seconds | default 900 = SEAM-13 `enrollment_request_ttl` [ARCH] short-lived (MVP §15 L1023) |
| `interval` | u32 seconds | default 5 |
| `device_code` | base64url, 32 random bytes | secret polling credential; never displayed or logged [ARCH] (DIST §3 L86) |
| `console_id`, `console_identity` | | the card compares with its pin again (SEAM-13 §3.6 rule 2) |
| `console_role` | `production` \| `pdk` | shown to the operator; the card re-checks it in the redeem body and in `HELLO_ACK` and audits a change |
| `binding_generation` | u64 | (0.6) [PROPOSED] (OD-CON-29) echoes the generation the console accepted: g for a new binding, the binding's own generation for a re-authorization. The card refuses a 201 carrying any other value with `CON_OWNER_CONFLICT`, refused alone (nothing journalled; SEAM-13 0.32 §3.16 rule 1) |

The card keeps `device_code`, `request_nonce` and `dz` ID in its pending claim record (SEAM-19 `0x8023`
`EnrollmentClaim`, MGT / CON; CON fields in `host-journal-con.v1.cddl`) sealed with a key derived
from `MK` (SEAM-13 floors HMAC derivation pattern), so a crash before redeem can resume [PROPOSED].

(0.6) [PROPOSED] **The generation of a new binding** (OD-CON-29, closed in draft; the card's half is SEAM-13 0.32
§3.16 "The `ConsoleBinding` subject", rule 1). For a create whose claim kind is `console_pairing` or `transfer`
(§3.4.3 derives it from `prior_binding`), the console accepts exactly g = `binding_floor` + 1 and never picks a
generation itself:
- **Conflict.** It answers `CON_OWNER_CONFLICT` if its own record for `node_id` (in any state, a `Removed` tombstone
  included) or `prior_binding.binding_generation` is ≥ g. Every g a card sends is already counted in its floor, so
  this happens only after a card-side rollback or restore. A `binding_floor` of `u64::MAX` gives no g, and the console
  refuses it with `CON_OWNER_CONFLICT` too (`state_conflict`, 409): no generation above that floor exists for it to
  accept. A conforming card never sends one (§3.4.1), so only a non-conforming client can, and the create field is
  pre-authentication input; the console never answers it with `DM_GENERATION_OVERFLOW` or any other `internal`-kind
  code, which would let an unauthenticated caller trigger a server-fault response. No §6.1 `invalid_argument` code
  fits a field value that cannot be honoured (`CON_SCHEMA_UNSUPPORTED` is the schema major, and
  `CON_IMPORT_REFERENCE_MUTABLE` an import reference), so the generation conflict code is used.
- **Supersede.** An unredeemed reservation the console holds for the node is superseded, and does not count in its
  record for the conflict rule, only when all of these hold:
  (a) the new create is `MK`-signed and verified, with the same `node_id` and the same `MK` SPKI SHA-256 as the old
  reservation;
  (b) the old reservation was never redeemed (no credential was fetched under it); "abandoned" means exactly that;
  (c) the console store transaction that accepts g also cancels the old device authorization (`Cancelled`, §3.4.7),
  so a late approval or redeem of the old `user_code` fails;
  (d) the supersede is audited (`con.enrollment.superseded`, §3.25).
  A redeemed g stays `CON_OWNER_CONFLICT`.
- **Console hygiene only** (OD-CON-29, L1 of its plan check). No card-side safety property depends on this
  conflict check or on the supersede: the card accepts only its own stored g at the 201 and at redeem (§3.4.4;
  SEAM-13 §3.16 rule 1), whatever a console answers.
- **Retries and the crash window.** A create with the same `request_id` and CSR while pending is answered with the
  same response, g included (the `request_id` row). The reservation is journalled before the create is sent
  (§3.4.1), so the only window is journalled, then sent, then a crash. On restart the card either resumes the same
  request with the stored g and `binding_floor` (an idempotent retry at the console) or ends it (the pending record
  moves to `removed` and keeps g, §3.5.1). Its next create proposes g + 1, which is above the console's record, so
  nothing conflicts.

A re-authorization keeps the record's `binding_generation` (§3.4.3, §3.6.3); the console checks its `binding_floor`
digest like any create but reads no generation from it.

[PROPOSED] (#1122, lane nv-stx3) **§3.4.2, card side: the claim seal (ruling R-S1). This replaces "sealed with a key derived from MK". [PROPOSED]**
- K = `ServiceKeyStore::derive_secret("mk", "nv-stx/con/claim-seal-key/v1")`: HKDF-SHA256, salt
  `nv-stx/keystore-derive/v1`, the MK's PKCS#8 as input key. It is the floor MAC's derivation with its own info label.
- AES-256-GCM. Each seal draws a fresh 96-bit nonce from the system CSPRNG. Nonces are never derived or reused, and
  any rewrite re-seals.
- AAD is 100 bytes: `"nv-stx/con/claim-seal/v1"` (24) ‖ 0x00 ‖ be16(0x8023) ‖ u8(claim kind) ‖ node_id(16) ‖
  claim_id(16) ‖ binding_id(16) ‖ request_id(16) ‖ be64(key_epoch at seal).
- Plaintext (89 B) = `nvstx-dcbor-v1` `{1: dz bstr16, 2: request_nonce bstr32, 3: device_code bstr32}`. The 201's
  base64url `device_code` is decoded first and refused unless it is exactly 32 bytes.
- Stored in console-claim body key 6 `sealed` = nonce(12) ‖ ciphertext(89) ‖ tag(16), 117 B, and key 7
  `seal_key_epoch` (uint ≥ 1).
- A seal opens only under the current key epoch. A seal that does not open (another MK, another record, another
  epoch, a flipped byte) makes the claim unredeemable. It is never re-sent under the same dz.
- The plaintext is zeroized and never logged, journalled in clear or returned.
- Golden vectors: `tools/fixture-ref/con_claim_seal_ref.py` (Python `cryptography`, fixed nonce) →
  `services/nv-stx-agent/tests/data/con-claim-seal-v1.txt`.
- Enforced as INV-CON-05; test evidence is CT-CON-05 (card half) and CT-CON-44 (the vectors).

[PROPOSED] (#1122, lane nv-stx3) **§3.4.2 / §3.5.1 console pin (ruling G2). [PROPOSED]**
- `expected_trust.ca_sha256` = SHA-256 of the anchor certificate's DER. The card stores no CA bytes, so the anchor
  must appear in the chain the console presents. The leaf must chain to it under webpki. `spki_sha256`, when given,
  must equal the leaf's SPKI hash. The leaf SAN must name the expected console identity.
- System roots are never used.
- Provisioned trust (trust-ref 0) is refused at register for now. A missing `ca_sha256` is 422 `MGT_FIELD_INVALID`
  (`expected_trust`), checked before any journal write.

[PROPOSED] (#1122, lane nv-stx3) **§3.4.2 card-side mapping of the contact (ruling G3). [PROPOSED]**
- **TLS handshake:**
  - an expired leaf is `ID_CERT_EXPIRED`;
  - a leaf not valid for the expected console identity (name) is `CON_WRONG_CONSOLE`;
  - an anchor not in the chain, an SPKI mismatch or a bad chain is `ID_CERT_CHAIN_INVALID`;
  - any other connect or TLS failure, a timeout, or an over-cap or malformed response is
    `ERR_DEPENDENCY_UNAVAILABLE`.
- **201 checks:**
  - `binding_generation` ≠ the reserved g is `CON_OWNER_CONFLICT`. It is refused alone and nothing more is
    journalled.
  - A `console_identity` that differs from the pinned identity is `CON_WRONG_CONSOLE`.
  - A `verification_uri` or `verification_uri_complete` that is not absolute https on `console_url`'s origin is
    `CON_WRONG_CONSOLE`. **New proposal**: the plan said "refused" without naming a code.
- **Console problem documents** pass through only for `CON_FINGERPRINT_MISMATCH`, `CON_WRONG_CONSOLE`,
  `CON_OWNER_CONFLICT`, `CON_ENROLLMENT_BUDGET_EXHAUSTED`, `CON_SCHEMA_UNSUPPORTED` and `ID_KEY_POSSESSION_FAILED`.
  Anything else is `ERR_DEPENDENCY_UNAVAILABLE`.
- The pin is checked in the handshake, so no request byte reaches a console that fails it.

[PROPOSED] (#1122, lane nv-stx3) **§3.4.2 notes (G5, G7). [PROPOSED]**
- Slice 2a adds no card-side audit kind. Batch 2 (claim rev 2, state 2) carries no audit event.
- There is no resume: every attempt has one fresh request nonce. The resume rule comes with redeem (slice 2b).

[PROPOSED] (#1153, lane nv-stx3) **SEAM-23 §3.4.2, the resume rule (closes G7):** the eligibility rule above. An unsealable claim fails and is never sent (R-S1).

#### 3.4.3 Approval and denial (console administrator)

| Route | Body | Rule |
|---|---|---|
| `GET /v1/system/device-authorizations?user_code=…` | | Normalizes case and `-`; returns at most one pending item with fingerprint, `device_hint`, source address, requested actions and age; failed lookups count against the caller's budget (§3.4.6) |
| `GET /v1/system/device-authorizations/{dz}` | | Item status for administrators; never returns `device_code` |
| `POST /{dz}/approve` (`If-Match`, `Idempotency-Key`) | `{expected_fingerprint, expected_request_nonce_sha256?, delegated_actions[], groups[]?, labels{}?, reason}` | Action `console:devices.approve` [PROPOSED] (SEAM-14 `ActionId`, §3.22); `expected_fingerprint` must equal the request ⇒ else `CON_FINGERPRINT_MISMATCH`; `delegated_actions ⊆ requested_actions`; the console's own role ceiling applies (§3.5.3) |
| `POST /{dz}/deny` | `{reason}` | Terminal `denied` |

Ownership checks at approval [ARCH] one owner, rebind only by transfer or local recovery (ADMIN §1.3 L68; DIST §3
L96); mechanics [PROPOSED]:

| Console registry state for `node_id` | Same `MK` SPKI? | Result |
|---|---|---|
| none | — | New registration: `binding_generation = 1`; (0.6) the card's reservation g instead (§3.4.2; OD-CON-29) |
| `Removed` tombstone | any | New registration: `binding_generation = tombstone + 1`; floors kept; (0.6) the card's reservation g instead, refused with `CON_OWNER_CONFLICT` unless g is above the tombstone's generation (§3.4.2) |
| `Registered` to this console, never connected with the issued credential | yes | Re-issue: same `binding_generation`, `credential_generation + 1`, old credential revoked (crash between redeem and journal; DIST §3 L87 reconcile); (0.6) within §3.4.4's re-delivery window the card redeems its own stored g again; a later `console_pairing` create carries a new reservation above the record and is a new registration at that g, the old credential revoked (§3.4.2) |
| `Registered` to this console, active | yes | Re-authorization of an expired/revoked credential (§3.6.3): same binding, `credential_generation + 1` |
| `Registered` to this console | no | Requires `recovery: true` and action `console:devices.recover`; treated as recovery rotation (SEAM-13 §3.5); `key_epoch` must be greater |
| (0.5) `Revoked` or `Transferred` | either | As the `Registered` rows above, for the `MK` check and the generation alike ((0.6) OD-CON-29 is settled: a new binding takes the card's reservation g, which the console accepts or refuses, §3.4.2, and the console never picks a generation; a `reauthorization` keeps the record's), except that a `reauthorization` of a `Transferred` record's binding is refused (`CON_OWNER_CONFLICT`): the transfer revoked it on the card. Never treated as a `Removed` tombstone, which only the console's own `DELETE` creates (§3.7.3) |
| Card reports another console's binding (`agent` hint) and no transfer authorization | — | Allowed only as local transfer started by the node administrator (the card-side claim says so); console marks `transfer_in` |

(0.5) [PROPOSED] The create request carries no claim kind, so the console derives it from `prior_binding`: absent is
`console_pairing`; naming this console and the record's `binding_generation` is `reauthorization`; naming another
console is `transfer`; naming this console with any other generation is `CON_OWNER_CONFLICT`. The different-`MK` row
applies to every claim kind, a `transfer` included. (0.6) OD-CON-29 is settled (closed in draft): the generation of
a new binding (`console_pairing` or `transfer`) is the card's reservation, `binding_floor` + 1, which the console
accepts exactly or refuses (§3.4.2); the console never picks one. A `prior_binding` that names this console when the
console holds no record for the node, or only a `Removed` tombstone, stays `CON_OWNER_CONFLICT`, permanently.

Automation (`/nv-dev-core`) uses exactly this route with `expected_fingerprint` and `expected_request_nonce_sha256`
obtained over trusted SSH [ARCH] (ADMIN §1.3 L70; DIST §3 L92); there is no approve-all action [ARCH] (DIST §3 L92).

[PROPOSED] (#1142, lane nv-stx3) **SEAM-23 §3.4.3, deny:** `POST /{dz}/deny {reason}` with the console session. Pending moves to Denied.
- A deny of Approved or Cancelled is `CON_OWNER_CONFLICT`, of Redeemed `CON_AUTHORIZATION_CONSUMED`, of Expired `CON_AUTHORIZATION_EXPIRED`.
- A repeat deny is `CON_AUTHORIZATION_DENIED`.
- `reason` is not stored.

#### 3.4.4 Redeem (card → console)

`POST /v1/system/device-authorizations/{dz}/redeem`: route [PROPOSED]; single-use atomic consumption [ARCH] (DIST §3 L87):

| Field | Type | Rule |
|---|---|---|
| `device_code` | base64url | constant-time compare with the stored hash (the console stores SHA-256 of the code only) |
| `poll_seq` | u64 | strictly increasing per authorization |
| `pop` | `{alg, sig_b64}` | `MK` signature over `SHA-256("nv-stx/con/redeem/v1" ‖ 0x00 ‖ dz_id(16) ‖ request_nonce(32) ‖ be64(poll_seq))`; failure ⇒ `ID_KEY_POSSESSION_FAILED` |

| Outcome | HTTP | Code (SEAM-20) | Card action |
|---|---|---|---|
| Pending | 400 | `CON_AUTHORIZATION_PENDING` | wait `interval` |
| Faster than interval | 400 | `CON_AUTHORIZATION_SLOW_DOWN` | `interval += 5 s`; three slow-downs ⇒ console expires the authorization |
| Denied | 403 | `CON_AUTHORIZATION_DENIED` | claim fails; audit |
| Expired | 410 | `CON_AUTHORIZATION_EXPIRED` | claim fails; operator renews (new request) [ARCH] safe renewal (MVP §18 L1340) |
| Approved, first redeem | 200 | — | journal then report success |
| Approved, repeat redeem with valid proof within 10 min of consumption | 200 | — | same credential re-delivered (idempotent reconciliation, no new credential) |
| Any other redeem after consumption | 409 | `CON_AUTHORIZATION_CONSUMED` | — |

Success body:

| Field | Type | Meaning |
|---|---|---|
| `console_id`, `console_identity`, `console_role` | | pin and role |
| `binding_generation`, `credential_generation`, `delegation_revision` | u64 | starting generations; (0.6) for a new binding `binding_generation` is exactly the card's stored reservation g (below) |
| `delegated_actions` | array | effective action set |
| `credential_chain_der_b64` | array of base64 | leaf (key = `MK`, SAN `nvstx://mgmt/console/<console_identity>/node/<node_id>/binding/<binding_generation>`, SEAM-13 profile) + device-management CA |
| `credential_not_after` | RFC 3339 | default issue + 7 d (SEAM-13 `mgmt_credential_ttl`) |
| `desired_state_key_spki_b64` | base64 | pinned for §3.15.3 receipts and §3.7 transfer authorizations |
| `alg` | `{credential_sig: tstr, desired_state_sig: tstr}` (COSE/X.509 algorithm names) | actual algorithms used, recorded on both sides [ARCH] (MKT §14 L685) |
| `channel_url` | URL | `https://<console>/v1/system/registered-devices/<node_id>/channel` |
| `channel_params` | object | initial limits (§3.14.6) |

(0.6) [PROPOSED] **Card checks on a success body** (OD-CON-29; SEAM-13 0.32 §3.16 "The `ConsoleBinding` subject",
rules 1 and 2, which run in nv-stx-agent before the redeem batch):
- **A new binding** (`console_pairing`, `transfer`) is activated only at exactly its pending record's stored g
  (§3.5.1 key 6), and only while g is still the card's floor, that is while no later create has reserved above it.
  A pending record a later create superseded (a second registration while one is pending) is refused alone with
  `CON_OWNER_CONFLICT` and keeps counting in the floor; so is a success body, like a 201 (§3.4.2), that carries
  another `binding_generation`, or whose credential leaf's SAN `/binding/<binding_generation>` segment (SEAM-13
  §3.6) differs from the stored g.
- **A re-authorization** follows rule 2: a binding a held `ConsoleBinding` entry covers is refused alone with
  `ID_FLOOR_ROLLBACK`, a missing or stale revoked set with `ID_REVOCATION_FEED_STALE`, and a card with no feed at all
  proceeds (§3.6.3).
- **Refused alone** means nothing is journalled, the received credential is dropped and the node keeps its state.
- **The redeem batch** that moves the record to `active` keeps key 6 and writes no key 22 or 23. The clamp map rides
  only on reservation frames (§3.5.1).

[PROPOSED] (#1142, lane nv-stx3) **SEAM-23 §3.4.4:**
- `credential_not_after` is RFC 3339 with milliseconds; `alg` is `ecdsa-p256-sha256` for both keys; `channel_url` is absolute on the console origin; `channel_params` is `{}` until §3.14.6.
- The console stores the issued chain, so a re-delivery is byte-identical (INV-CON-06).
- INV-CON-48 is enforced at serve (the keys must differ).
- The single redeem-digest implementation is `nv_stx_identity::cert::redeem_digest`.

[PROPOSED] (#1153, lane nv-stx3) **SEAM-23 §3.4.4, card poll rules:**
- `poll_seq = max(last + 1, now_ms)`, liveness only; `CON_REPLAY_REJECTED`, 5xx, 429 and I/O are transient (+5 s, cap 60 s).
- Terminal on CONSUMED, OWNER_CONFLICT, concealed 404 and `ID_KEY_POSSESSION_FAILED`. Give-up at `expires_at + 600 s` gives `expired_local`.
- A refused 200 journals nothing and leaves the claim authorized.
- PoP `alg` is `ecdsa-p256-sha256`: an ECDSA signature over the 32-byte digest, sig_b64 in standard base64 DER.

#### 3.4.5 Unattended enrollment

[ARCH] An unattended provisioning profile may use an explicitly issued, short-lived, single-use enrollment
authorization bound to the intended console/device scope, supplied through a protected input or file descriptor,
never a command-line secret or shared factory token (DIST §3 L90; MVP §15 L1023). [PROPOSED] Content is SEAM-13's
`EnrollmentGrant`; this seam adds the routes `POST /v1/system/enrollment-grants` (action `console:devices.approve`),
`GET` list/item and `POST /{eg}/revoke`. A create request carrying a valid grant whose `allowed` set matches the
fingerprint is approved automatically with the grant's `delegated_actions` and consumed in the same store batch;
any mismatch leaves the authorization `pending` for a human. Grants are never wildcards (OD-CON-15 shared with
OD-ID-10).

[PROPOSED] As built (#1229, WP-D1-01 task 4, lane nv-stx4; `services/nv-stx-console/src/api/grants.rs`):
- **Create.** `POST` takes `{allowed_fingerprints, delegated_actions, ttl_s}`: 1..=16 `NodeFingerprint` display forms,
  1..=8 `ActionGroup` names and `ttl_s` 1..=86 400 (SEAM-13 `identity.enrollment.grant_max_ttl_s`). Anything else is
  `ERR_MALFORMED_MESSAGE`. The 201 is the view plus `enrollment_grant`, the COSE_Sign1 (ES256, device-management CA)
  in standard base64; this answer is the only place the signed bytes appear.
- **Read.** `GET` (list, oldest first) and `GET /{eg}` answer the view `{enrollment_grant_id, allowed_fingerprints,
  delegated_actions, issued_by, issued_at, not_after, state, consumed_by}`, never the bytes or their digest. `state`
  is `active`, `consumed`, `revoked` or `expired`; `expired` is an active grant past `not_after`, derived at read and
  never written.
- **Revoke.** `POST /{eg}/revoke` `{reason}` (≤ 256 bytes, not stored) makes an active grant `revoked`, expired or
  not. A repeat on a revoked grant answers the view and writes nothing; a consumed grant is
  `CON_AUTHORIZATION_CONSUMED`; an unknown `eg` is the concealed 404.
- **Session.** All four routes need an unrestricted console session not under `must_change`, else 403 `AUZ_DENIED`.
- **Consumption at create (§3.4.2).** The console finds the grant by the SHA-256 of the presented bytes (≤ 4 KiB of
  base64), so only a grant it minted can match. A usable grant is active, before `not_after`, allows the card's
  fingerprint, shares at least one action with `requested_actions`, and the node has no registration under another
  MK. It approves the authorization with grant ∩ requested (in request order; a production console never delegates
  `dev`), with `approved_by` = the grant's issuer, and is consumed (`consumed_by` = the `dz`) in the same store batch.
  Any other grant leaves the authorization pending for a human.
- **Audit.** Each create, revoke, consumption and mismatch writes one `con.enrollment.grant_*` audit record in the
  same store batch (kinds: SEAM-18), naming IDs and a code only, never the grant bytes or a user code. A mismatch
  carries the nearest CON code: unknown grant `CON_AUTHORIZATION_DENIED`, consumed `CON_AUTHORIZATION_CONSUMED`,
  revoked `CON_CREDENTIAL_REVOKED`, expired `CON_AUTHORIZATION_EXPIRED`, fingerprint not allowed
  `CON_FINGERPRINT_MISMATCH`, no common action `CON_ACTION_NOT_DELEGATED`, another MK's registration
  `CON_OWNER_CONFLICT`.

#### 3.4.6 Pre-authentication budgets

[ARCH] Enrollment preserves pre-authentication budgets and the no-0-RTT rule (MVP §15 L1023; MVP §12 L868);
enrollment has shared per-source/device/code attempt budgets, atomic single use and safe operator renewal (CHECK
§H2 L66); floods of repeated claim attempts show bounded allocations and effective shared claim budgets while
authorized work keeps its reserves (MVP §18 L1340). [PROPOSED] Initial values (counters live in the console store,
so HA replicas share them):

| Budget | Default | On exhaustion |
|---|---|---|
| Creates per source address (IPv4 /32, IPv6 /64) | 10 per minute, 60 per hour | `429` `CON_ENROLLMENT_BUDGET_EXHAUSTED`, no state created |
| Pending authorizations per (`node_id`, `MK` SPKI SHA-256) | 1 | a new valid request from the same key supersedes the older one (`Cancelled`); a request with a different key never cancels another key's request (the `node_id` is not secret before registration, so cancelling by `node_id` alone would let anyone abort a real card's enrollment) |
| Pending authorizations per `node_id` across distinct keys | 3 | `429` `CON_ENROLLMENT_BUDGET_EXHAUSTED`; audit `con.enrollment.key_conflict` (possible impersonation); the approving administrator sees every pending fingerprint for that `node_id` |
| Creates per `node_id` | 20 per day | `429` |
| Pending authorizations per console | 1 024 | `429` |
| Failed `user_code` lookups per administrator principal | 10 per 10 minutes | `429`; audit `con.enrollment.lookup_throttled` |
| Failed approvals (fingerprint mismatch) per authorization | 3 | authorization invalidated (`expired`) |
| Redeem calls per authorization | `interval` spacing; 3 `slow_down` | authorization expired |
| Request body | 16 KiB | `413` before parse |
| Connection/handshake budgets | SEAM-12 class `mgmt` | SEAM-12 |

#### 3.4.7 Device-authorization state machine (console)

```mermaid
stateDiagram-v2
  [*] --> Pending: create (budgets pass)
  Pending --> Approved: approve (fingerprint matches) or valid unattended grant
  Pending --> Denied: deny
  Pending --> Expired: TTL, 3 slow_down, 3 failed approvals
  Pending --> Cancelled: card cancels (device_code + PoP) or a newer request from the same node key
  Approved --> Redeemed: first valid redeem (atomic: consume + credential + RegisteredDevice)
  Approved --> Expired: TTL without redeem
  Redeemed --> [*]
  Denied --> [*]
  Expired --> [*]
  Cancelled --> [*]
```

Terminal records are retained 30 days for audit and reconciliation, then compacted to a digest row
(`dz`, `node_id`, outcome, `request_nonce` SHA-256) [PROPOSED].

### 3.5 The binding on the card

SEAM-17 owns the card routes (`/v1/system/console-bindings`, claims) and the `ConsoleBindingView`; SEAM-19 owns
journal framing and assigns record types `0x8020` (`ConsumedClaim`) and `0x8021` (`ConsoleBinding`) to this seam's
payload ownership (SEAM-19 §3.20). This section fixes the payloads and lifecycle.

#### 3.5.1 Journal payloads (`schemas/records/con/host-journal-con.v1.cddl`) [PROPOSED]

Deterministic CBOR (RFC 8949 §4.2.1), integer keys, `payload_version = 1`:

```cddl
console-binding = {             ; record 0x8021 (critical)
  1: bstr .size 16,             ; binding_id (cb)
  2: tstr,                      ; console_url (https, ≤ 2048)
  3: tstr,                      ; console_identity (expected SAN)
  4: console-pin,
  ? 5: bstr .size 16,           ; console_id (cs)
  6: uint,                      ; binding_generation (≥ 1); (0.6) in a pending record, the card's reservation g
  ? 7: uint,                    ; credential_generation (≥ 1)
  ? 8: uint,                    ; key_epoch at issue
  ? 9: [+ bstr],                ; credential chain, DER, leaf first
  ? 10: uint,                   ; credential_not_after, Unix seconds (console clock)
  ? 11: [* action-group],       ; effective delegated actions
  12: [* action-group],         ; card-side ceiling (local authority)
  ? 13: uint,                   ; delegation_revision
  14: binding-state,            ; 0 pending, 1 active, 2 transferring, 3 revoked, 4 removed
  15: channel-state-cfg,        ; 0 disabled, 1 enabled
  ? 16: console-role,           ; 0 production, 1 pdk
  ? 17: bstr,                   ; desired_state_key SPKI DER
  ? 18: uint,                   ; established_at journal seq
  ? 19: uint,                   ; last accepted desired-state revision (§3.15.3)
  ? 20: transfer-pending,       ; §3.7.2
  ? 21: uint,                   ; revoked_credential_floor (highest revoked credential_generation)
  ? 22: uint,                   ; (0.6) binding_floor read before this reservation (§3.4.2); key 6 = this + 1;
                                ; present exactly when state = 0 (pending), absent in every other state
  ? 23: revocation-clamps,      ; (0.6) cumulative ConsoleBinding clamp map at this reservation; present exactly
                                ; when state = 0 (pending), absent in every other state (the decoder enforces both)
}
revocation-clamps = { * clamp-key => clamp-value }   ; (0.6) ≤ 64 entries (the cap); order and uniqueness from the
                                                     ; deterministic encoding (map keys sorted bytewise, no duplicates)
clamp-key = [
  bstr .size 16,                ; id: the feed entry's RevocationId (SEAM-13 §3.16)
  bstr .size 16,                ; subject: ConsoleBinding { node_id } without its bound, so this card's own node_id
]
clamp-value = [
  uint,                         ; signed_bound: below_binding_generation as signed, at the apply that set the clamp (≥ 1)
  uint,                         ; clamp: the bound the card enforces (1 ≤ clamp ≤ signed_bound; SEAM-13 §3.16 rule 3)
]
console-pin = { 1: trust-ref, ? 2: bstr .size 32 }   ; trust-ref: 0 provisioned | {1: SHA-256 of CA file}; 2: SPKI SHA-256
consumed-claim = {              ; record 0x8020 (critical)
  1: bstr .size 16,             ; claim_id (nc)
  2: uint,                      ; kind: 1 console_pairing, 2 transfer, 3 reauthorization
  3: bstr .size 32,             ; SHA-256(dz_id ‖ request_nonce)
  4: bstr .size 16,             ; console_id
  5: uint,                      ; consumed at journal seq
  6: uint,                      ; prune_not_before, Unix seconds (expiry + 24 h; SEAM-13 floors rule)
}
action-group = uint             ; §3.5.3 codes
```

Rules [PROPOSED]: the binding's move to `active`, the consumed claim, `IdentityFloors` update (SEAM-13) and the
audit record are one journal batch, `fdatasync`ed before the card reports success [ARCH] (DIST §3 L87; ADMIN §1.1
L36). `console register` (`POST /v1/system/console-bindings`, SEAM-17 §3.17.2) first writes this record in state
0 `pending` with keys 1-4, 12, 14 and 15 only: key 2 `console_url`, key 3 the expected identity taken from
`console_url`, key 4 `expected_trust` as `console-pin`, key 12 `requested_groups`, key 15 `channel_enabled`; (0.6)
and with keys 6, 22 and 23, the reservation (below). It is written in one batch with its `console_pairing`
`EnrollmentClaim` `0x8023` [ARCH] node creates binding records
with the selected endpoint and expected trust (ADMIN §1.3 L62); layout [PROPOSED]. Keys 5, 7-11, 13 and 16-18 are
present exactly when the state is not `pending`, except on a record moved straight from `pending` to `removed`
(§3.5.2, §6.2), which keeps only the pending keys other than 22 and 23 (below); the redeem batch that moves the record to `active` sets them.
(0.6) [PROPOSED] Key 6 left that list: every `0x8021` is written first by a new-binding create (`console_pairing`
here, `transfer` in §3.7.1), which sets key 6 to its reservation, and every later frame of the record carries the same
key 6 in every state. Keys 22 and 23 are present exactly on a frame in state `pending` (a reservation frame) and
absent from every other frame: activation, the moves to and from `Transferring`, to `Revoked` and to `Removed` (a
pending record moved to `removed` included), renewal, rotation and re-authorization (nv-stx's LOW-B on #707, replacing
0.6's first-draft carry-forward). That keeps a no-op revoke's record comparison (SEAM-13 0.32 §3.3 item 8) and the
Recovery class of a real revoke or unregister free of map changes. A re-authorization creates no `0x8021` and writes
no key 22 or 23 value (SEAM-13 0.32 §3.16 rule 1).
(0.6, replacing "A pending record sets no SEAM-13 floor") Every `0x8021` counts in the card's console-binding floor at
its key 6, pending, expired and removed records included (SEAM-13 0.32 §3.16 "The `ConsoleBinding` subject"), and a
pending record moved to `removed` keeps its g. The device code and private keys are never in these payloads. Compaction
never drops a binding, its generations or consumed claims [ARCH] (MVP §3 L206).

(0.6) [PROPOSED] **The reservation and the clamp map** (OD-CON-29, closed in draft; the rules are SEAM-13 0.32 §3.16
"The `ConsoleBinding` subject", rules 1-3, which this seam cites and does not restate; this seam owns their encoding,
the cap, the settled rule and the relief):
- **Keys.** Key 6 of a pending record is the reservation g = key 22 + 1 (§3.4.2). Key 23 is the cumulative map from
  (`id`, `subject`) to (signed bound, clamp) that SEAM-13 rule 3 records; its CDDL is `revocation-clamps` above. The
  clamps that rule 3 holds in memory become durable in the next reservation's batch, inside that reservation's key 23.
  A record's key 6 never changes after its reservation. A decoder refuses:
  - a frame without key 6;
  - a `pending` frame without key 22 or 23, or whose key 6 is not key 22 + 1;
  - a frame in any other state that carries key 22 or 23;
  - a map over the cap (more than 64 entries);
  - an entry whose clamp is 0 or above its signed bound.
- **Reservation frames are kept (fail closed).** The map lives only on reservation frames. Any SEAM-19 compaction or
  fold of `0x8021`:
  - keeps the newest reservation frame verbatim, even when a later frame of the same record moved it on;
  - keeps the maximum key 6, which is the counting rule's input;
  - never removes a reservation frame, by folding or otherwise, except by merging an older one into the two items
    above, so the journal always still holds the maximum key 6 and the newest reservation frame (SEAM-13's "never to
    absence").
  A fold that kept only each record's newest frame would drop the map once its binding activated. A re-delivered
  entry would then be re-clamped at the higher current floor. That fails closed, not open: the higher clamp covers
  more generations, never fewer, so a binding reserved after the entry's first apply (CT-CON-56's B at 8) would be
  refused re-authorization and denied by verifier consumers, an availability loss and never a security one. The frame
  is kept because SEAM-13 consents to a fold of `0x8021` only on these conditions (SEAM-13 0.32 §3.16 "The
  `ConsoleBinding` subject" and §13 item 5; nv-stx's #707 SEAM-19 conditions, (c) as corrected by its LOW-B):
  - (b) the fold's check proves, on the full journal and on the folded one, equal values of the maximum
    `binding_generation` over every `0x8021` (removed and expired reservations included), each (`id`, `subject`)'s
    signed bound and clamp, and each binding's latest state and `revoked_credential_floor`;
  - (c) it never drops the frame that carries the clamp map, on which rule 3's "never lowered" and "what enforcement
    reads" depend.
- **The authoritative map** is key 23 of the newest reservation frame: the `pending` frame with the highest key 6.
  Only reservations raise the floor and each takes floor + 1, so that frame is the latest reservation. It is never
  "the latest frame in journal order", which would be an activation or a revoke carrying no map.
- **Cap.** At most 64 entries. An entry encodes in at most 54 bytes: the key `[bstr16, bstr16]` is 35, and the value
  `[u64, u64]` is at most 19. A full map is therefore at most 3,458 bytes (64 × 54, plus a 2-byte map header).
  - Only a `pending` frame carries the map. It holds no credential chain (that arrives at redeem). Its largest other
    field is key 2 `console_url`, which alone is at most 2,048 bytes (about 2 KiB; 2,052 encoded with its key and
    3-byte string header). Key 3, the identity taken from it, is at most 253 bytes (§3.4.2
    `expected_console_identity`; 256 encoded). The remaining pending keys (1, 4, 6, 12, 14, 15, 22 and the outer map
    header) take at most 151 bytes (key 12 counted at its 16-group limit with 2-byte codes). With a full map (3,459
    encoded with its key) a pending frame is therefore at most 3,459 + 2,052 + 256 + 151 = 5,918 bytes, about
    5.8 KiB.
  - The largest frame without a map is an active binding with its P-256 chain (SEAM-13 §3.6: `MK` and `MTK` are
    ECDSA P-256). That is about 1.5 KiB DER for the leaf and the issuing CA, plus the same key 2 and key 3 (up to
    2,308 bytes) and under 0.5 KiB of other fields, about 4.2 KiB.
  - Both stay within this seam's binding bound of ≤ 8 KiB with chain (§8, the core-owned mutable state row) and far
    under the NVJ1 frame's `MAX_PAYLOAD` of 65,536 B (`nv-stx-journal`). Sizes are ASSUMED, from the encodings stated
    here.
  - A credential algorithm with larger certificates (for example a post-quantum chain) re-checks this bound before
    it is adopted (nv-stx's SEAM-19 condition (d) on #707).
  - At a reservation the card writes the authoritative map plus the clamps applied since, less every settled entry
    (pruning, below). The reservation is refused with `CON_CLAMP_MAP_FULL` when the map it must write would hold more
    than 64 entries after settled entries are pruned; a map of exactly 64 that this reservation does not grow is
    written and the reservation succeeds. A refused create is refused alone, before any journal write, and nothing is
    sent (§3.4.1, §6.1). This fails closed and costs availability only.
- **g_min.** The lowest key 6 over every `0x8021` in state `pending` (superseded ones included, which is
  conservative), `active`, `transferring` or `revoked`; `binding_floor` + 1 when there is none. These are the
  bindings the card could still activate or re-authorize. The feed never writes a `0x8021` state: the only writers
  of `→ Revoked` are the local revoke route, `con.binding.console_revoked` and §3.7.1's completing batch (§3.6.2). So
  every `revoked` record was revoked outside the feed and could still be re-authorized (§3.6.3), and a binding
  revoked only by the feed is still `active` in its record and counted. No cause field is needed.
- **Settled entries** (an exception to SEAM-13 0.32 §3.16 rule 3's "no reservation commits while an applied entry's
  clamp is not durable", co-decided with nv-stx7 under OD-CON-29; SEAM-13's pointer to it is SEAM-13 0.33 (owed)). An
  entry whose signed bound is ≤ g_min is settled. It needs no stored clamp, and neither the current reservation nor
  any later one writes it (pruning: it is left out of the key 23 the reservation writes), so rule 3's durability duty
  is met by irrelevance, not by a write. It is safe because:
  - g_min never decreases. A reservation is `binding_floor` + 1, above every held generation; a binding leaves the
    set only through `removed`; and `Active → Revoked` and `Revoked → Active` keep the generation.
  - (1) Enforcement and rule 2 read a settled entry's signed bound, which is ≤ g_min, so it covers no generation the
    card holds or could activate or re-authorize.
  - (2) "Settled" is re-evaluated against the current g_min at each reservation, and an entry is never un-settled,
    because g_min only rises.
  - (3) A later copy of a settled or pruned `id` is a first apply: clamp = min(signed bound, floor + 1), stored only
    when its signed bound is > g_min. A raised copy of a settled entry whose new signed bound is > g_min is therefore
    the one way a settled `id` re-enters the map, and then max(stored, min(new, floor + 1)) equals the first-apply
    value. Any re-apply of a settled entry clamps to ≤ its signed bound ≤ g_min and covers nothing held.
  - Like every re-clamp at a higher floor, these re-applies fail closed, never open: a higher clamp only covers more
    generations (the fold bullet above). Pruning is a reservation's own write, not a fold of `0x8021`, so SEAM-13's
    consent conditions (b) and (c) (stated there) are untouched by it: the newest reservation frame, which a fold
    keeps verbatim, is the one that already leaves the settled entries out.
  - An entry still in the current verified set but missing from the map, and not settled, is clamped as a first
    apply at the current floor (SEAM-13 rule 3).
  - Settling and pruning touch only the clamp map, never the in-memory revoked set.
- **Relief.** The in-contract relief for a full map of legitimate entries is the node administrator unregistering
  stale `Revoked` bindings (`DELETE`, §3.7.3: `Revoked → Removed`), which raises g_min and settles the entries below
  it. Any other operator relief must never drop the clamp of an entry that the current verified set holds, and must
  be audited; none is defined, so a full map otherwise stays a stated residual (OD-CON-29).
- **Versions.** `payload_version` stays 1: no writer of `0x8021` exists yet (WP-D0-10, and
  `schemas/records/con/` does not exist), so no record of the earlier shape can be on any card.

(0.5) [PROPOSED] **The `transfer` claim.** The `0x8023` kind-2 body is this seam's (SEAM-17 §3.13.1 defines the
envelope; the body's CDDL comes into this file with the binding code). It holds at least the claim ID, the old
binding's `binding_id`, a state (pending, consumed, cancelled, or aborted on expiry or denial) and, for a §3.7.2
offer, the `ta_id` and the authorization's `not_after`. Key 20 `transfer-pending` names that claim while the binding
is `Transferring`. A claim that holds a `ta_id` is kept at least until `not_after` + 24 h, the same margin as key 6
above, so it outlives the authorization: §3.7.2 step 2's held-`ta_id` check cannot lapse while the authorization
could still be accepted, after a re-authorization (same `binding_generation`) too.

[PROPOSED] (#1103, lane nv-stx3) **§3.5.1, CDDL file.** `schemas/records/con/host-journal-con.v1.cddl` is the schema of record for 0x8021
ConsoleBinding and the 0x8023 console-claim body, payload_version 1.
- Part 1 is the §3.5.1 block verbatim.
- Part 2 spells out the value sets the block names only in comments: binding-state, channel-state-cfg,
  console-role, action-group 1..8, trust-ref, console-pin and revocation-clamps.
- Part 3 is `console-claim-v1`, ruling R1: `{1 claim_id bstr16, 2 binding_id bstr16, 3 request_id bstr16, 4 state = 1, 5 rev >= 1}`.
  - Unknown keys are refused, and no ID may be all-zero.
  - The claim kind must be 1, 2 or 3.
  - There is no expiry and no sealed sub-map until payload_version 2 (slice 2, together with its sealing scheme).

[PROPOSED] (#1103, lane nv-stx3) **§3.5.1, codec and vectors.** `nv_stx_console_proto::binding` is the only codec for both payloads, and `encode`
refuses what `decode` refuses.
- The golden vectors are `crates/nv-stx-console-proto/tests/vectors/host-journal-con-v1.txt`. They come only from
  `tools/fixture-ref/con_host_journal_ref.py` (`--check`), never from the codec (`ct_con_44_*`).
- The URL boundary (2048/2049 bytes) and the clamp-map cap (64/65) are built in `ct_con_44` from nv-stx-dcbor values.

[PROPOSED] (#1103, lane nv-stx3) **§3.5.1, residual: key 20.** `transfer-pending` (key 20) has no CDDL body, so the codec refuses it until §3.7.2
defines one.

[PROPOSED] (#1122, lane nv-stx3) **§3.5.1 and `schemas/records/con/host-journal-con.v1.cddl` Part 3 (ruling R-S2). [PROPOSED]**
- The 0x8023 console claim stays at `payload_version` 1.
- New claim state 2 `authorized`. Body keys 6 `sealed` (bstr, exactly 117) and 7 `seal_key_epoch` (uint ≥ 1) are
  present exactly when the state is 2.
- The reason for staying at v1: slice 1 never shipped, so no card holds a claim frame. A v2 would make nv-stx-auth's
  `decode_item` / `bootstrap_store` refuse the frame at start.
- The CDDL already says this. Drop the text "until payload_version 2".
- CT-CON-44 now covers authorized-claim vectors (con_host_journal_ref.py).

[PROPOSED] (#1153, lane nv-stx3) **SEAM-23 §3.5.1:**
- The 0x8020 payload as built: `{1 claim_id, 2 v1, 3 request_key = SHA-256(dz ‖ request_nonce), 4 console_id, 5 consumed_at = its own frame seq, 6 prune_not_before = expires_at_s + 86 400}`. Reader rule: a claim named in an 0x8020 is consumed.
- 0x8023 state 3 `failed` with key 11 `cause` (1 denied, 2 expired, 3 consumed, 4 owner_conflict, 5 unknown, 6 pop_refused, 7 unsealable, 8 expired_local).
- State-2 keys 8 `expires_at_unix_ms`, 9 `console_id` and 10 `console_role`, present exactly in state 2 (payload v1).
- 0x8021 key 9 = [leaf, CA] DER, with the CA identified by SPKI only.

#### 3.5.2 Binding lifecycle (card)

```mermaid
stateDiagram-v2
  [*] --> Pending: console register (pending binding + console_pairing claim journaled, SEAM-17 §3.17.2)
  Pending --> Active: redeem success journaled
  Pending --> Removed: claim cancelled, denied or expired (no credential issued, keeps its generation in the floor, 0.6)
  Active --> Transferring: transfer started (local or owner-authorized §3.7.2)
  Transferring --> Active: transfer aborted or expired
  Transferring --> Revoked: new binding with another console activated (same journal batch)
  Transferring --> Revoked: credential revoked (local or console), cancelling the pending transfer in the same journal batch (0.5)
  Transferring --> Removed: local unregister (DELETE), cancelling the pending transfer in the same journal batch (0.5)
  Active --> Revoked: credential revoked (local or console), or card-side revoke
  Revoked --> Active: re-authorization with the same console (§3.6.3)
  Revoked --> Revoked: (0.6) defence only, local revoke only - raises key 21 to the binding's own credential_generation, fires at most once (§3.7.1)
  Active --> Removed: local unregister (DELETE)
  Revoked --> Removed: local unregister
  Removed --> [*]
```

[ARCH] At most one active binding per card by default; a PDK and a production console never both own a card
(ADMIN §1.3 L68; DIST §2.2 L71). [PROPOSED] The card refuses to activate a second binding while one is `Active` or
`Transferring` unless the new binding's journal batch revokes the old one atomically.

**Leaving `Transferring` (0.5)** [PROPOSED]. [ARCH] Revocation works with the console offline, and there is no
indefinite offline management authority (ADMIN §1.3 L74); rebinding needs the owner workflow or local recovery
(DIST §3 L96). A transfer in progress therefore never blocks a revocation or an unregister:
- **Allowed as in `Active`.** A binding in `Transferring` can have its credential revoked (locally by the node
  administrator, or by the console through the card's handler; §3.6.2) or be unregistered (§3.7.3), exactly as in
  `Active`. A transfer never makes either one refused.
  At the host-journal audit floors and the state budget, the batch is classified as SEAM-13 §3.3 item 8 says (below).
- **The transfer is cancelled in the same batch.** The binding's `0x8021` change, the `transfer` claim's `0x8023`
  moving to cancelled (§3.7.1; for a §3.7.2 offer, the claim carries the `ta_id`), the audit record and the operation's own records
  are one batch. That batch carries no record of another operation. A §3.7.1 local transfer's own SEAM-17 operation
  is ended as cancelled in a later batch of its own (SEAM-17's operation rules), so the exit stays within SEAM-13
  §3.3 item 8's batch rule. Cancelling is the fail-safe choice: a §3.7.2 transfer was started by the console whose credential may
  now be revoked, and one in progress must never complete toward a console that console chose. It also means console A
  can end a local transfer away from itself by revoking its own credential. That is deliberate (fail-safe over
  availability). The node administrator then unregisters and registers with the new console (floors kept; (0.6) the
  new binding takes the card's reservation, §3.4.2).
- **A cancelled transfer never activates a binding.** The §3.7.1 completing batch (new binding, old binding `Revoked`,
  consumed claim, audit) commits only if, read under the journal's single writer at commit, the old binding is still
  `Transferring` and the `transfer` claim it names is still pending. Otherwise the redeem response is discarded,
  nothing is journalled and the received credential is dropped (the `MK` never left the card). The revoke and
  unregister batches re-check the same state, so whichever batch commits first wins. If the completion won, the old
  binding is already `Revoked` (transferred): a revoke of it changes nothing and returns the binding's current view
  (state `revoked`; SEAM-17 owns the route's response), and a `DELETE` of it moves it
  `Revoked → Removed` as for any revoked binding (floors kept). Neither touches the new binding; revoking or
  unregistering that is a separate request. An abort or expiry (`Transferring → Active`) commits under the same
  precondition, so it never follows a revoke, an unregister or a completion. This precondition is the guard; the
  cancelled `0x8023` is its record.
  Stopping the poll alone would not do: §3.5.2's one-active-binding rule no longer applies once the old binding is
  `Revoked` or `Removed`.
- **The new console.** After the batch the card stops polling console B and cancels its pending device authorization
  there when reachable (§3.4.7, `device_code` + PoP; the cancelled `0x8023` keeps its sealed `device_code` until the
  authorization's TTL). An approved or unreachable authorization expires instead. A `RegisteredDevice` that console B
  created from a redeem the card discarded never connects (liveness `NeverConnected`, then `Unreachable`), grants
  nothing on the card, and is removed by B's administrator (§3.7.3).
- **Floors and what comes next.** The `revoked_credential_floor` and the binding's floors are kept (§3.6.2, §3.7.3). A
  discarded §3.7.2 `TransferAuthorization` is never accepted again: its `ta_id` stays in the cancelled claim for the
  retention §3.5.1 sets, and §3.7.2 step 2 refuses a `ta_id` the card already holds. From `Revoked` the next step is
  re-authorization with the same console (§3.6.3) followed by a new transfer, or unregister and a new registration.
  From `Removed`, only a new registration.
- **Audit.** The batch's audit record (`con.binding.revoked` or `con.binding.removed`, §3.25) also carries the cancelled
  claim's ID, the `ta_id` for a §3.7.2 offer, and the initiator side (`local` or `console`).
- **Class at the audit floors (SEAM-13 §3.3 item 8).** The `transfer` claim's cancellation written in these two batches
  is Recovery-class: `transfer` is one of SEAM-23's claim kinds (SEAM-17 §3.17.1, codes 1-3), so SEAM-23 classifies it as
  that record's owning seam. The batch therefore keeps the class of its binding change. The binding changes
  `Transferring → Revoked` and `Transferring → Removed` are Recovery-class only once SEAM-13 lists them as `Recovery`
  rows (SEAM-13 0.31, requested in §11). Until then SEAM-13's mapping rule would make every operation that can write
  them ordinary, the `Active` revocation included. For that reason this change lands with SEAM-13 0.31 or after it, and
  no writer implements these exits before both are on main.

#### 3.5.3 Action groups and delegation

[ARCH] Registration grants only explicitly delegated management actions (ADMIN §1.3 L68); the console's deployment
credential grants only admitted management actions (DIST §4 L121); the channel carries the existing node API
operations, never shell commands, and never cluster operations masquerading as local maintenance (ADMIN §1.3 L65;
DIST §4 L115). [PROPOSED] Each node route in the SEAM-17 route registry that is `channel_delegable` carries one
`x-nv-stx-channel-group` tag; a request is allowed only if its group is in the binding's effective set:

| Code | Group | Node routes and operations (node authority only) | Production-role default | PDK-role default |
|---|---|---|---|---|
| 1 | `observe` | `GET` discovery, `/v1/capabilities`, `/v1/health`, `/v1/readiness`, `/v1/operations`, services, config export, package/installation/upgrade inspection, bounded log/audit/diagnostic queries | yes | yes |
| 2 | `packages` | `S/plugin-packages/uploads` for every `artifact_kind` except `core`; `POST S/plugin-packages` registration of staged artifacts | yes | yes |
| 3 | `installations` | `S/plugin-installations` create/patch/enable/disable/revoke/delete and their PCFG configuration routes | yes | yes |
| 4 | `core_upgrade` | uploads with `artifact_kind = core`; `S/upgrades` plan/start/cancel/status | yes | yes |
| 5 | `node_config` | node `S/config` validate/apply; node `/network-config` (except the management address the channel itself uses, which changes only locally); topology tag updates (audited, MVP §11 L776; MVP §16 L1091) | yes | yes |
| 6 | `service_ops` | node service start/drain/restart, only for the services and actions the card advertises in node `/services` (ADMIN §9.3 L295); an unadvertised action is `CON_ACTION_NOT_DELEGATED` | yes | yes |
| 7 | `dev` | `dev.*` card operations (SEAM-17 §3.18.4); effective only while the card's mode is `Development` and the request carries a matching `DevBinding` | no | yes |
| 8 | `transfer` | owner-initiated transfer offer (§3.7.2) | no | no |

`standard` = groups 1-6. Effective set = card-side ceiling (chosen locally with `--allow`; default `standard` plus
`dev`, sent as `requested_actions` at create) ∩ approval set ∩ console-role ceiling (a `production` console's ceiling
excludes `dev`; group 8 is never in any default). Widening requires both sides:
a local `nv-stxctl console allow` on the card and a console administrator `PATCH` (§3.22); narrowing by either side
takes effect at once and increments `delegation_revision` [PROPOSED]. Never delegable regardless of group
[PROPOSED] list (SEAM-17 §3.17.4), each item grounded in [ARCH] rules: `/local/v1/*` and the development-mode
transitions (local-only, ADMIN §9.5 L332); `/v1/recovery/*`, recovery-policy and local-account administration
(independent local recovery survives binding removal, ADMIN §1.3 L62; local credentials never reach the console,
ADMIN §1.3 L58); node `/roles` (service roles need their separate admission path, DIST §3 L88; ADMIN §9.3 L295);
binding transfer to a console other than through group 8 (ADMIN §1.3 L68); and every cluster-authority route
(DIST §4 L115).

### 3.6 Credentials: renewal, revocation, expiry and key rotation

[ARCH] Credential renewal proves current binding authority and key possession; revocation fences queued commands
and refresh; unlink/revoke closes the channel and rejects stale binding generations without the console online
(ADMIN §1.3 L68, L74). Required production credential leases still expire by policy (DIST §3 L96).

#### 3.6.1 Renewal (card-originated over the channel) [PROPOSED]

Starts at 50 % of lifetime with ±10 % jitter (SEAM-13 profile). The card opens a card-originated stream with
`ChannelOp::Named("con.credential.renew")`:

| Field | Type | Rule |
|---|---|---|
| `binding_generation`, `credential_generation`, `key_epoch` | u64 | must equal the console's record |
| `renew_nonce` | 32 B | from the current `HELLO_ACK` |
| `pop_sig` | bytes | `MK` signature over `SHA-256("nv-stx/con/renew/v1" ‖ 0x00 ‖ node_id ‖ session_id ‖ renew_nonce ‖ be64(credential_generation))` |

The console issues `credential_generation + 1` and returns the chain. The card journals the new credential
(`0x8021` update) before using it, emits `CardEvent::CredentialInstalled`, then reconnects with it within
`credential.overlap_s` (default 1 h). The console accepts the previous generation only for HELLO during the overlap
and revokes it on the first HELLO with the new one or at overlap end.

(0.6) [PROPOSED] **Renewal reads the feed** (OD-CON-29; this closes the point SEAM-13 0.32 §3.16 and §13 item 5 left
open with this seam). Before it journals the new credential, the card runs SEAM-13 0.32 §3.16 rule 2's feed check on
the active binding, in nv-stx-agent:
- a binding a held `ConsoleBinding` entry covers (at its clamped bound): `ID_FLOOR_ROLLBACK`;
- the revoked set missing, or older than `identity.feed.max_staleness_s`: `ID_REVOCATION_FEED_STALE`;
- a card with no feed at all: the renewal proceeds.

A refusal is refused alone: nothing is journalled and the received credential is dropped. Renewal makes no
reservation (rule 1 applies to new bindings only).

[PROPOSED] (#1178, lane nv-stx3) **SEAM-23:**
- RN-2 to RN-6 as ruled in the renew plan.
- `operation_key` absent or malformed gives 400 `ERR_MALFORMED_MESSAGE`; a key that does not match `renew_operation_key` gives 409 `CON_BINDING_STALE`.
- The body's `key_epoch` is compared with the session HELLO's, because the console record holds no key epoch.
- Protocol violations, a non-increasing `seq` included, give SESSION_ERROR `ERR_MALFORMED_MESSAGE`.
- A record deleted mid-renewal gives 409 `CON_CREDENTIAL_REVOKED`.
- HELLO_ACK `credential_status` stays 0 during the overlap.
- **Review MED-1:** pin the presented leaf to the stored chain before generation revoke.
- **Review MED-2:** proposed amendment of RN-5/RN-6. Keep the replay and previous-generation admission until the first HELLO at the new generation, bounded by the old leaf's `notAfter` instead of `overlap_s`. This would change §3.6.1's "or at overlap end".
- The console rollback floor (review LOW-4).

[PROPOSED] (#1183, lane nv-stx3) **SEAM-23:**
- §3.6.1 card renewal as ruled in RN-7.
- The minimum interval (0.4 of the lifetime) after an install.
- The wait cap re-arms the timer.
- `CardEvent::CredentialInstalled` is not built (no EVENT frames yet).
- The feed check is a stub until the feed slice.
- The "of the current leaf" lifetime needs the accessor.

[PROPOSED] (#1187, lane nv-stx3) **SEAM-23:** the RN-7 schedule uses the leaf's own window.

#### 3.6.2 Revocation

| Initiator | Route | Effect |
|---|---|---|
| Console administrator | `POST S/registered-devices/{device_id}/credentials/revoke` | Console records the generation as revoked, drops the per-device queue, sends `SESSION_ERROR(CON_CREDENTIAL_REVOKED)`, closes; refuses HELLO with any generation ≤ revoked; device `registration_state = Revoked`. (0.5) The card, on that `SESSION_ERROR` or on a HELLO refused with `CON_CREDENTIAL_REVOKED`, journals its `0x8021` → `Revoked` with `revoked_credential_floor` at the session's own `credential_generation`, from `Active` or `Transferring` (cancelling a pending transfer, §3.5.2 "Leaving `Transferring`"), only for the session's own binding (HELLO key 6) and only when that generation is its current one (below). (0.5) The console revokes every `credential_generation` up to the highest it issued for the binding |
| Node administrator (card) | `POST S/console-bindings/{id}/credentials/revoke` (SEAM-17; local, works with the console offline) | Card journals `revoked_credential_floor`, closes the channel, rejects any frame bearing that generation; sends `con.binding.released` if connected ((0.5) reason `revoked`) |

After revocation the card stops reconnecting (no backoff loop) until a local re-authorization or unregister
[PROPOSED]; this keeps the default "no indefinite offline management authority" [ARCH] (ADMIN §1.3 L74).

(0.5) [PROPOSED] The card writes a console-initiated revocation through one handler of its own, the named operation
`con.binding.console_revoked` for SEAM-13 §3.3 item 8's mapping test, never through a route a caller selects. ((0.6)
`con.binding.console_revoked` is a SEAM-23 operation name for that handler, not a SEAM-18 audit kind; the handler's
audit event is `con.binding.revoked`, §3.25. nv-stx's #694 review; SEAM-13 0.33 (owed) says the same on its side.) It is
the "card-side revoke" of §3.5.2's `Active → Revoked` edge: the card has no other writer of `→ Revoked` than this
handler, the node administrator's revoke route and §3.7.1's completing batch. It acts only on a
`SESSION_ERROR(CON_CREDENTIAL_REVOKED)` or HELLO refusal received in a session whose server passed the `console-pin`
check (§3.10). It acts only on the binding the session was opened for, the `0x8021` record whose `binding_id` is the
session's HELLO key 6, and only while that record is `Active` or `Transferring` and the session's `credential_generation`
is its current one, so a late notice in an earlier binding's session never touches a binding that replaced it. The floor
it writes is that generation, never a value taken from the message. A `CON_CREDENTIAL_REVOKED` in a session of an
older generation of the same binding (the `credential.overlap_s` window after a renewal, §3.6.1) writes nothing and
moves the channel to `Backoff`, not `Revoked`. The card then reconnects with its current generation, and the console,
which revokes every generation it issued for the binding, refuses that HELLO with `CON_CREDENTIAL_REVOKED`; the handler
acts on that refusal. The card sends HELLO only with its journalled current generation (§3.6.1), so a HELLO refusal
always concerns the current one. Any other `SESSION_ERROR` code (`CON_BINDING_STALE` included),
a transport loss or a `GOAWAY` changes neither the binding nor a pending transfer.

On the console side, `con.binding.released` carries the card's reason (§3.13: `transferred`, `revoked` or `removed`),
because the same notice ends a completed transfer (§3.7.1) and a revocation or unregister. The console sets the
device's `registration_state` from it, from `Registered` or `Transferring` only: `transferred` gives `Transferred`;
`revoked` and `removed` give `Revoked`. On any of the three the console revokes every `credential_generation` up to the
highest it issued for the binding (its own value, never one from the message), so HELLO with any of those generations
is refused; only a later re-authorization or registration issues a usable one. A card's notice never creates the
`Removed` tombstone, whose approval row accepts any `MK` (§3.4.3); only the console's own `DELETE` does (§3.7.3). A
reason outside 1-3, or a missing body, changes nothing and is audited (`con.channel.rejected`, §3.25). The console sets `Transferring` only from
`Registered`, when the card accepts its §3.7.2 offer or reports a transfer start (`BindingNotice`, §3.13), and returns
it to `Registered` only from `Transferring`, when its own authorization expires or is denied or the card reports the
transfer aborted (`BindingNotice`).
Without that message the record keeps its state, and its liveness turns `Stale` and then `Unreachable`. This is
bookkeeping only: the card's floor already refuses the revoked generation.

(0.6) [PROPOSED] **The mirror rule** (OD-CON-29; SEAM-13 0.32 §3.16 rule 3 depends on it and §13 item 5 asks it of
this seam). Each console revocation of a binding that reaches the revocation feed as a `ConsoleBinding { node_id,
below_binding_generation }` entry (mirrored from CON for verifier consumers) reaches it under a new `RevocationId`, or
under an existing `id` only with a strictly higher signed `below_binding_generation`. It is never folded into an `id`
whose signed bound is already at or above the new one: the signed state would not change, the card would keep the
old clamp, and a feed-revoked binding could stay re-authorizable, which fails open.

#### 3.6.3 Expiry and re-authorization [PROPOSED] (OD-CON-11)

If the credential expired (for example the card was offline longer than its lifetime), the channel state becomes
`credential_expired`. Recovery is a fresh device-authorization ceremony started locally with
`sudo nv-stxctl console renew` (claim kind `reauthorization`): same console, same `binding_generation`,
`credential_generation + 1`, approval by a console administrator with fingerprint confirmation. There is no grace
renewal with an expired credential.

(0.6) [PROPOSED] (OD-CON-29; SEAM-13 0.32 §3.16 rule 2) A re-authorization reserves nothing. A binding that a held
`ConsoleBinding` entry covers (at its clamped bound) is not re-authorizable: the card refuses the redeem alone with
`ID_FLOOR_ROLLBACK`, or with `ID_REVOCATION_FEED_STALE` while the revoked set is missing or stale, and only a new
binding, reserved by the card (§3.4.2), restores management. A binding revoked outside the feed (the local revoke
route, or `con.binding.console_revoked`, §3.6.2) stays re-authorizable when no entry covers it, at its own
generation.

#### 3.6.4 Key rotation

`MK` rotation is SEAM-13's (continuity vs recovery rotation). Over this seam: continuity rotation uses
`ChannelOp::Named("con.key.rotate")` carrying the new CSR and SEAM-13 `RotationStatement`; the console issues a
credential for the new key with `credential_generation + 1` and records `key_epoch + 1`. Recovery rotation (for
example after development exit, PDE §3 L68) goes through re-authorization (§3.6.3) with `recovery: true` [PROPOSED].
(0.6) [PROPOSED] (OD-CON-29) Continuity rotation runs the same feed check as renewal (§3.6.1) on the active binding
before it journals the new credential: `ID_FLOOR_ROLLBACK` when an entry covers it, `ID_REVOCATION_FEED_STALE` when
the revoked set is missing or stale, and it proceeds on a card with no feed; it reserves nothing. Recovery rotation is
a re-authorization and follows §3.6.3.

### 3.7 Transfer, unregister, console loss and replacement

[ARCH] Rebinding requires local authenticated authority or a current-owner-authorized transfer under enrolled
policy, never a claim reset or reused code; removing a console association does not reset enrollment floors,
erase customer storage or authorize a new owner (ADMIN §1.3 L68). Unregister removes the management relationship
only; it does not erase customer data, leave the cluster or remove providers (DIST §3 L96). Console loss or
provider removal never makes an enrolled card unclaimed (MVP §15 L1025). The PDK cannot silently seize a production
console's card (ADMIN §9.5 L330).

#### 3.7.1 Local transfer (node administrator)

`sudo nv-stxctl console transfer --url URL [pin options]` creates a claim of kind `transfer` and runs §3.4 against
the new console. The old binding enters `Transferring`: only `observe` requests are honoured from the old console.
On redeem success the card writes, in one batch: new binding (`binding_generation` = (0.6) the reservation g of its
pending `0x8021`, §3.4.2, replacing 0.5's "old + 1"), old binding `Revoked`, consumed claim, audit. (0.6) [PROPOSED]
Like every write that moves a binding to `Revoked`, the completing batch sets the old binding's
`revoked_credential_floor` (key 21) to its current `credential_generation`. A later revoke of that binding therefore
changes nothing (§3.5.2). SEAM-23 states both halves (nv-stx's LOW-A on #707):
- The completion batch sets key 21, so the next edge is unreachable.
- That edge is still listed as a defence transition, Revoked → Revoked:
  - it is taken by the local revoke route only (SEAM-13 0.32 r2 Recovery row);
  - its only change raises `revoked_credential_floor` to the binding's own `credential_generation` (never above it);
  - every other field is unchanged;
  - it fires at most once per binding (the next revoke is a no-op).

(0.6) [PROPOSED] (OD-CON-29) The transfer's create reserves exactly like a pairing (§3.4.1): the new binding's pending `0x8021` (claim kind
`transfer`) carries g = `binding_floor` + 1, the stored floor and the clamp map, journalled before the create leaves
for the new console, with the same three refusals before it. The old console sees `con.binding.released` (0.5: reason `transferred`) if
connected, otherwise HELLO rejection (`CON_BINDING_STALE`) when it is next contacted [PROPOSED]. (0.5) The completing batch
commits only while the old binding is still `Transferring` and the claim still pending. A revocation or unregister
during the transfer cancels it (§3.5.2 "Leaving `Transferring`").

#### 3.7.2 Owner-authorized transfer [PROPOSED] (OD-CON-14)

Only when the binding's effective set includes group 8 `transfer` (opt-in at registration, never default):

1. Console A: `POST S/registered-devices/{device_id}/transfer` `{to_console_url, to_console_identity, to_console_spki_sha256?, ttl_s ≤ 3600}` → `TransferAuthorization` = COSE_Sign1 (desired-state key) over `{ta_id, node_id, binding_generation, from_console_id, to_console_identity, to_pin, not_after, nonce}`.
2. Console A sends it as `ChannelOp::Named("con.transfer.offer")`; the card checks the signature against its pinned desired-state key and the generations, stores `transfer-pending`, enters `Transferring`. (0.5) It refuses an authorization whose `not_after` has passed or lies more than 3600 s plus SEAM-13's `identity.max_clock_skew_s` ahead on its trusted clock (OD-CON-22), and a `ta_id` it already holds, including one that a cancelled transfer discarded (§3.5.2 "Leaving `Transferring`").
3. The card runs §3.4 against console B with `transfer_authorization` attached; console B's administrator still approves with fingerprint confirmation.
4. Completion as §3.7.1. Expiry or denial returns the old binding to `Active`. A revocation or unregister cancels it (0.5, §3.5.2).

(0.6) [PROPOSED] (OD-CON-29) The `binding_generation` in step 1's `TransferAuthorization` names console A's
**active** binding generation, never a reservation. Step 3 reserves for console B as §3.7.1 does. On expiry or
denial the old binding returns to `Active`, and B's pending record stays and keeps counting in the floor, after it
moves to `removed` too (§3.5.1; SEAM-13 0.32 §3.16 rule 1).

#### 3.7.3 Unregister and removal

| Side | Action | Effect |
|---|---|---|
| Card | `DELETE S/console-bindings/{id}` (local) | Binding `Removed`; (0.5) `con.binding.released` (reason `removed`) if connected, then channel closed; floors kept; local management unchanged [ARCH] (ADMIN §1.3 L62; ADMIN §8 L259) |
| Console | `DELETE S/registered-devices/{device_id}` | Revokes the credential if not revoked; record becomes a `Removed` tombstone keeping `node_id`, `MK` SPKI SHA-256 and generation floors; never touches the card's data |

[PROPOSED] (#1664, WP-D1-01 S2.1, lanes nv-stx4 and nv-stx3 as owner; on main at f65aba775) **The card's unregister as
built** (`services/nv-stx-agent/src/mgmt/console.rs` `ConsoleHost::unregister`; route and answers: SEAM-17 §3.17.2):
- `Active → Removed` and `Revoked → Removed` only. The batch is the `0x8021` frame at `removed` (every other key kept:
  key 6 stays in the floor, keys 7 and 21 stay readable, and nothing reads the credential or pin keys again) with its
  J1 `con.binding.removed` record, one `fdatasync`, in SEAM-13 §3.3 item 8's teardown class, so a card at the audit
  mutation floor can still leave its console.
- §3.5.2: `Pending → Removed` and `Transferring → Removed` are not served yet. Both answer 409
  `ERR_OPERATION_NOT_CANCELLABLE` with nothing journalled: no cancelled-claim state and no transfer route exist on
  main, so the 0.5 `Transferring` exit (INV-CON-55) is still owed, and a transferring binding has no local exit until
  it lands.
- A repeat on a `removed` binding writes no state batch and one audit-only `con.binding.removed` with `unchanged`
  (SEAM-13's no-op rule) and answers 204, not the current view.
- §3.13: if a session is up, the channel is marked released before the journal lock drops; the session's select is
  biased to the release arm, so a request racing the release is refused `CON_BINDING_STALE` and never answered. The
  card sends `con.binding.released` (reason 3 `removed`), then `GOAWAY(CON_BINDING_STALE)`, and waits for the
  console's close for at most 2 s (a host bound, not a contract value); the channel task ends either way.
- §3.25: the record is action 14 with node-root as actor and the request ID as field 12. `ConBindingRemoved` gains
  the unregister form, fields 5-8: `from_state` (1 active, 3 revoked, 4 removed), `credential_generation` (key 7, 0
  if never established), `unchanged` (exactly when `from_state` = 4) and `initiator` (1 local); `claim_id` is empty
  and `cause` is 0. Difference from the PR's row text: the PR body named cause `consumed` as a stand-in; main writes
  cause 0 and tells an unregister from a failed claim by `initiator` and `from_state`. A named "unregistered" cause
  code is still owed.

#### 3.7.4 Console loss

The card keeps its binding and keeps reconnecting with bounded backoff (§3.14.4). Admitted workloads continue
subject to leases [ARCH] (MVP §3 L80; DIST §4 L123). If the console store and identity keys are lost beyond
restore, the operator moves each card with a local transfer (§3.7.1) to a new console [PROPOSED]; there is no
automatic re-claim.

#### 3.7.5 Replacement cards

[ARCH] A replacement BlueField is enrolled and its fresh NVIDIA evidence validated before desired configuration is
recovered from the surviving quorum; copying old state does not inherit trusted status (MVP §17 L1202).
[PROPOSED] A replacement is always a new registered device with its own `NodeId`; the console never copies the old
device's credential, binding or delegated actions; operators mark the old record `Removed`.

### 3.8 The outbound control channel: transport binding

[ARCH] The channel is an outbound, mutually authenticated TLS connection initiated by the enrolled card, operating
behind firewalls/NAT without an inbound deployment port, carrying bounded request/response messages for the same
published node APIs, never a remote shell (DIST §4 L115; ADMIN §1.3 L65). It provides multiplexing, bounded queues,
reconnect/backoff and credential rotation (DIST §6 L148). The card advertises `authority_scope=node`, immutable node
identity, credential generation and capabilities (DIST §4 L115). A direct HTTPS connection is an optional explicitly
configured transport of the same contract (DIST §4 L115). The default unconfigured host opens no outbound console
connection; once enrolled, the channel's costs are part of the enrolled footprint (ADMIN §1.3 L74). TLS 0-RTT is
disabled on management/control endpoints (MVP §12 L868).

[PROPOSED] (OD-CON-02) Default binding:

| Property | Value |
|---|---|
| Endpoint | `POST /v1/system/registered-devices/{device_id}/channel` on `console.api` |
| TLS | SEAM-12 policy `tls.console` (SEAM-13 profile `console-tls-v1`, §3.13.1): 1.3 only, no 0-RTT, no resumption across credential generations; client certificate = management credential (key `MK`); server verified against the binding's `console-pin` |
| HTTP | HTTP/2 (ALPN `h2`); one full-duplex request stream: the card's request body and the console's response body each carry `nvcc/1` frames |
| Request headers | `content-type: application/vnd.nv-stx.channel.v1`; `nv-stx-binding-generation`, `nv-stx-credential-generation` (redundant with HELLO; mismatch ⇒ `409` before streaming) |
| Response | `200` with the same content type, headers flushed immediately; any other status ends the attempt |
| Console checks before `200` | client chain to the device-management CA; leaf SAN node equals `{device_id}`; binding and credential generation current and not revoked; device not `Removed` |
| Alternate transport (feature `transport.pull`, OD-CON-02) | HTTP/1.1 long-poll pair `GET …/channel/pull` and `POST …/channel/push` carrying the same frames, for networks whose proxies break h2 duplex |
| Direct transport (feature `transport.direct`, OD-CON-02) | Console dials the card's `agent.mgmt`; the console presents a client certificate matching `console-pin`; each HTTP request carries the §3.11 binding fields as `nv-stx-*` headers; off by default |

[PROPOSED] (#1170, lane nv-stx3) **SEAM-23:**
- R-C1..R-C8 as ruled (channel-plan);
- the admission rule (no admitted stream by `REQUEST_DEADLINE`, or a refusal ⇒ the connection closes; an admitted session releases its `console.api` permit);
- the binding ID learned from the first HELLO.

[PROPOSED] (#1171, lane nv-stx3) **SEAM-23:**
- §3.8 card-side rules, and the shared constants in console-proto.
- R-C6: a console-ID mismatch closes with `CON_WRONG_CONSOLE`.
- R-C7: jitter range [d/2, d]; the backoff resets after HELLO_ACK.
- Card limits: heartbeat clamped to 10 ms-600 s; close after 16 KiB of data buffered past the send capacity.
- R-C8: an active binding with the channel disabled shows `disabled`.
- The key 12-20 placeholders as a known gap.
- CT rows for the four e2e tests.

[PROPOSED] (#1196, lane nv-stx3) **SEAM-23:**
- RN-9 in §3.8 / R-C4.
- RN-5/RN-6 as amended in §3.6.1 and §3.6.2. §3.6.1's "or at overlap end" becomes "or at the previous leaf's notAfter".
- The `credential.overlap_s` row in §8 and §3.26 is retired.
- In §3.6.1: the card closes on a renewal timeout; the validity-window refusal; the 3600 s floor.

### 3.9 Channel frame layout (`nvcc/1`)

[PROPOSED] The frame header deliberately mirrors SEAM-08 `nvrpc/1` (24 bytes, big-endian) with a different magic,
so the two protocols cannot be confused and one reviewed header parser pattern serves both.

#### 3.9.1 Header

| Offset | Size | Field | Type | Rule |
|---|---|---|---|---|
| 0 | 4 | `magic` | `[u8;4]` = `4E 56 43 43` ("NVCC") | mismatch: close without reply |
| 4 | 1 | `frame_version` | u8 = 1 | other: `SESSION_ERROR(CON_PROTOCOL_VERSION)` then close |
| 5 | 1 | `frame_type` | u8 | unknown: `SESSION_ERROR(ERR_MALFORMED_MESSAGE)` then close |
| 6 | 2 | `flags` | u16 | undefined bits set: protocol violation |
| 8 | 8 | `stream_id` | u64 | 0 = session; console-originated streams odd, card-originated even; strictly increasing per side; never reused in a session |
| 16 | 4 | `body_len` | u32 | ≤ negotiated `max_frame_body` (default 262 144, hard cap 1 048 576); checked before allocation |
| 20 | 4 | `reserved` | u32 = 0 | non-zero: protocol violation |

Flags: `0x0001 END_STREAM` (sender half-closed), `0x0002 BODY_FOLLOWS` (`DATA` frames follow a `REQUEST` or
`RESPONSE`). All others reserved.

[PROPOSED] (#1160, lane nv-stx3) Header faults are refused in the order magic, version, type, flags, reserved, body_len. Direction is checked before stream number, and CANCEL comes only from the stream's opener.

[PROPOSED] (#1160, lane nv-stx3) Flags are not checked per frame type; RESPONSE and DATA travel either way.

#### 3.9.2 Frame types (`schemas/rpc/console/v1/frame-types.toml`)

| `frame_type` | Name | Direction | Stream | Body |
|---|---|---|---|---|
| `0x01` | `HELLO` | card → console | 0 | CBOR `hello` (§3.10.1) |
| `0x02` | `HELLO_ACK` | console → card | 0 | CBOR `hello-ack` (§3.10.2) |
| `0x10` | `REQUEST` | either (opens stream) | new | CBOR `channel-request` (§3.11.1) |
| `0x11` | `RESPONSE` | either | existing | CBOR `channel-response` (§3.11.2) |
| `0x12` | `DATA` | either | existing | raw body bytes; last carries `END_STREAM` |
| `0x13` | `EVENT` | card → console | 0 | CBOR `card-event` (§3.13) |
| `0x20` | `CANCEL` | request sender | existing | CBOR `{1: reason uint, 2: detail tstr ≤ 256}` |
| `0x21` | `WINDOW_UPDATE` | either | existing or 0 | 4 bytes `u32` increment (bytes of `DATA`) |
| `0x30` / `0x31` | `PING` / `PONG` | either | 0 | 8 opaque bytes echoed |
| `0x40` | `GOAWAY` | either | 0 | CBOR `{1: last_accepted_stream uint, 2: reason uint, 3: retry_after_ms uint}` |
| `0x41` | `SESSION_ERROR` | either | 0 | CBOR `{1: error-status (SEAM-20 ErrorStatus), 2: detail tstr ≤ 256}`; sender closes |

```rust
// crates/nv-stx-console-proto/src/frame.rs
pub const MAGIC: [u8; 4] = *b"NVCC";
pub const FRAME_VERSION: u8 = 1;
pub const HEADER_LEN: usize = 24;
pub const DEFAULT_MAX_FRAME_BODY: u32 = 256 * 1024;
pub const HARD_MAX_FRAME_BODY: u32 = 1024 * 1024;

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameType {
    Hello = 0x01, HelloAck = 0x02, Request = 0x10, Response = 0x11, Data = 0x12, Event = 0x13,
    Cancel = 0x20, WindowUpdate = 0x21, Ping = 0x30, Pong = 0x31, GoAway = 0x40, SessionError = 0x41,
}
pub struct FrameHeader { pub frame_type: FrameType, pub flags: u16, pub stream_id: u64, pub body_len: u32 }
impl FrameHeader {
    /// SEAM-23 INV-CON-41: reject before any body allocation.
    pub fn decode(b: &[u8; HEADER_LEN], max_body: u32) -> Result<Self, FrameError> { /* ... */ }
    pub fn encode(&self, out: &mut [u8; HEADER_LEN]) { /* ... */ }
}
```

#### 3.9.3 Body encoding rules

| Rule | Tag |
|---|---|
| Structured bodies are deterministic CBOR (RFC 8949 §4.2.1 core deterministic encoding) with integer map keys; the same value always encodes to the same bytes | [PROPOSED] (matches the SEAM-19 journal and SEAM-13 records; OD-CON-03) |
| Key `0`, when present, is an array of critical keys; a receiver that does not understand a listed key rejects the message; unlisted unknown keys are ignored | [ARCH] unknown required ⇒ reject (MVP §4 L333; MKT §9 L493); mechanism [PROPOSED] |
| Node-API request and response bodies are carried unchanged as bytes (JSON as the HTTPS route defines it), inline up to 64 KiB, otherwise as `DATA` frames | [PROPOSED] same schemas on every path (PDE §4 L78) |
| Strings are UTF-8; IDs are 16-byte `bstr`; digests are 32-byte `bstr`; times on the wire are relative milliseconds except informational fields | [PROPOSED] |

[PROPOSED] (#1160, lane nv-stx3) Key 0 is non-empty and strictly ascending, and listing key 0 itself is an unknown critical key.

[PROPOSED] (#1160, lane nv-stx3) A non-uint top-level key is refused; nested maps ignore unlisted unknown keys (the MED ruling above, applied in C1b).

[PROPOSED] (#1160, lane nv-stx3) CBOR bodies are capped at 64 KiB, the dcbor limit (see the LOW above).

### 3.10 Session establishment

```mermaid
sequenceDiagram
  participant A as nv-stx-agent
  participant C as nv-stx-console (replica r)
  A->>C: TLS 1.3 (client cert = management credential), h2, POST …/channel
  C->>C: chain/SAN/generation/revocation checks; acquire device session lease (§3.14.5)
  C-->>A: 200 (stream open)
  A->>C: HELLO {identity, generations, mode, epoch, loaded core, pending ops, resume}
  C->>C: compare floors; supersede older session of this device (GOAWAY to it)
  C-->>A: HELLO_ACK {console_id, role, session_id, limits, heartbeat, renew_nonce, credential_status}
  Note over A,C: both sides may now open streams; console starts reconciliation (§3.21)
```

#### 3.10.1 `HELLO` (card → console)

| Key | Field | Type | Rule |
|---|---|---|---|
| 1 | `proto` | `[major, minor]` | `[1, 0]` |
| 2 | `features_required` | `bstr .size 16` | 128-bit `FeatureSet` the card relies on |
| 3 | `features_supported` | `bstr .size 16` | |
| 4 | `authority_scope` | `"node"` | [ARCH] (DIST §4 L115) |
| 5 | `node_id` | id128 | must equal the client certificate SAN |
| 6 | `binding_id` | id128 | |
| 7 | `console_id` | id128 | expected console |
| 8-10 | `binding_generation`, `credential_generation`, `delegation_revision` | uint | must equal the console record (or be the renewed generation during overlap) |
| 11 | `key_epoch` | uint | |
| 12 | `mode` | uint: 0 production, 1 entering_development, 2 development, 3 disabling, 4 production_ineligible | SEAM-19 `NodeMode` [ARCH] mode exposed through channel status (PDE §3 L60) |
| 13 | `development_epoch` | uint | [ARCH] (PDE §3 L60; ADMIN §9.5 L336) |
| 14 | `process` | `[boot_id bstr .size 16, start_counter uint]` | new process instance after any restart |
| 15 | `loaded_core` | digest | artifact digest of the running core (SEAM-19 §3.18 self-check) |
| 16 | `core_generation` | uint | |
| 17 | `journal_high_seq` | uint | |
| 18 | `capabilities_digest` | digest | SHA-256 of the canonical `/v1/capabilities` document; console fetches when changed |
| 19 | `inventory_revision` | uint | SEAM-11 report revision |
| 20 | `readiness` | `{1: management_ready bool, 2: data_ready bool, 3: [* {role, state}]}` | [ARCH] separate readiness states (DIST §3 L88; PDE §2 L31) |
| 21 | `pending_operations` | `[* {1: op_id, 2: idempotency_key tstr, 3: state uint}]` ≤ 64 | non-terminal operations started over a channel |
| 22 | `resume` | `? {1: last_session_id, 2: last_console_seq_acked uint}` | |
| 23 | `limits_offer` | §3.14.6 fields | |
| 24 | `desired_state_revision_seen` | `? uint` | §3.15.3 |

[PROPOSED] (#1160, lane nv-stx3) `binding_generation`, `credential_generation`, `development_epoch` and `heartbeat_ms` are ≥ 1; `key_epoch` and `delegation_revision` may be 0.

[PROPOSED] (#1160, lane nv-stx3) `boot_id` may be any 16 bytes.

[PROPOSED] (#1160, lane nv-stx3) Readiness roles are `{1: role tstr, 2: state uint}`.

[PROPOSED] (#1160, lane nv-stx3) HELLO key 12 uses SEAM-19 `NodeMode` wire codes; HELLO_ACK key 4 is `ConsoleRole`.

[PROPOSED] (#1296 T6a, carried by #1316; lane nv-stx4) Keys 12 and 13 come from the node's development-mode state,
read again before every connection attempt, never from a value cached at agent start. Key 13 is 1 when the node has
never entered development. A card without development-mode state reports `Production`.

#### 3.10.2 `HELLO_ACK` (console → card)

| Key | Field | Type | Rule |
|---|---|---|---|
| 1 | `proto` | `[major, minor]` | highest common minor |
| 2 | `features_required` | feature set | unknown bit ⇒ card sends `SESSION_ERROR(ERR_UNKNOWN_REQUIRED_CAPABILITY)` and closes |
| 3 | `console_id` | id128 | must equal the binding |
| 4 | `console_role` | uint 0 production, 1 pdk | |
| 5 | `session_id` | id128 (`cn`) | |
| 6 | `binding_generation` | uint | echo; mismatch ⇒ card closes with `CON_BINDING_STALE` |
| 7 | `credential_status` | uint: 0 ok, 1 renew_now, 2 superseded (overlap) | |
| 8 | `limits` | negotiated minima (§3.14.6) | |
| 9 | `heartbeat_ms` | uint | default 30 000 |
| 10 | `renew_nonce` | `bstr .size 32` | fresh per session |
| 11 | `console_time_ms` | uint | informational only; never used for authorization (SEAM-06 owns trusted time) |
| 12 | `features_enabled` | `? bstr .size 16` | (#1296 T6a, nv-stx3's ruling of 8 November 2026) [PROPOSED] the card's `features_supported` ∩ the console's own. Absent (an older console) means nothing beyond `features_required` is enabled. A bit the card did not offer, a `console_role` other than the role the card bound, or `channel.dev` enabled on a non-`pdk` binding ⇒ the card refuses with `ERR_MALFORMED_MESSAGE` |

#### 3.10.3 Feature bits (`schemas/rpc/console/v1/features.toml`) [PROPOSED]

| Bit | Name | Meaning | Stage |
|---|---|---|---|
| 0 | `channel.core` | this document's v1 framing and envelopes | M0 |
| 1 | `channel.data` | `DATA` frames and windows | M0 |
| 2 | `channel.events` | `EVENT` frames | M0 |
| 3 | `channel.card-requests` | card-originated `con.*` operations | M0 |
| 4 | `channel.dev` | `dev.*` operations (SEAM-17) | DEV-1 |
| 5 | `channel.desired-state-receipt` | §3.15.3 | M1 |
| 6 | `channel.transfer` | §3.7.2 | M1 |
| 7 | `transport.pull` | §3.8 alternate transport | M1 (if OD-CON-02 adopts it) |
| 8 | `transport.direct` | §3.8 direct transport | M3 (optional) |
| 9-63 | reserved, baseline | | |
| 64-127 | reserved, confidential layer (C0-C8) | | |

A message whose required feature is unknown is rejected, never stripped [ARCH] (MVP §4 L333).

[PROPOSED] (#1160, lane nv-stx3) `FeatureSet` is a big-endian u128 in its 16 bytes: bit n = 1 << n.

[PROPOSED] (#1296 T6a) Only a console of role `pdk` enables bit 4 `channel.dev`, and only when the card offered it.
The card enables `dev.*` handling for the session only when HELLO_ACK key 12 contains the bit.

### 3.11 Request and response envelopes

#### 3.11.1 `channel-request`

| Key | Field | Type / size | Rule | Tag |
|---|---|---|---|---|
| 1 | `request_id` | id128 | random per request; a retry of the same logical step reuses `operation_key`, not `request_id` | [PROPOSED] |
| 2 | `seq` | uint | per session and side, strictly increasing from 1 | [PROPOSED] |
| 3 | `target` | id128 `NodeId` | must equal the receiving card | [ARCH] reject cross-card replay (DIST §4 L115) |
| 4 | `binding_generation` | uint | must equal current | [ARCH] binding generation (ADMIN §1.3 L65) |
| 5 | `credential_generation` | uint | must equal the session's credential | [ARCH] (DIST §4 L115) |
| 6 | `delegation_revision` | uint | must equal current | [PROPOSED] part of "authorization generation" (DIST §4 L115) |
| 7 | `action_group` | uint (§3.5.3) | must equal the route's group and be effective | [ARCH] action scope (ADMIN §1.3 L65) |
| 8 | `op` | `{1: method uint, 2: path tstr ≤ 2048, 3: ? query tstr ≤ 2048}` or `{4: name tstr ≤ 64}` | HTTP form for node routes (`/v1/…` only); named form for `dev.*` and `con.*` | [ARCH] existing node API operations (ADMIN §1.3 L65) |
| 9 | `operation_key` | `? tstr` 16-128 B | required for every create/action/job request; becomes the node route's `Idempotency-Key` (SEAM-20 §3.16 format) | [ARCH] operation identity (DIST §4 L115); format SEAM-20 |
| 10 | `expected_revision` | `? tstr` | becomes `If-Match` | [ARCH] expected state revision (DIST §4 L115) |
| 11 | `headers` | `[* [name, value]]` ≤ 8 | allowlist: `content-type`, `accept`, `if-none-match`, `nv-stx-chunk-sha256` | [PROPOSED] |
| 12 | `ttl_ms` | uint 1 000-900 000 | card computes a local monotonic deadline at receipt; expired before dispatch ⇒ `CON_REQUEST_EXPIRED` | [ARCH] expiry (ADMIN §1.3 L65); relative form [PROPOSED] (INV-CON-42) |
| 13 | `on_behalf_of` | `? {1: principal id128, 2: display tstr ≤ 128}` | audit only, never authority | [PROPOSED] (SEAM-14 §3.19) |
| 14 | `dev` | `? DevBinding` (SEAM-17 §3.18.4; relative expiry `ttl_ms`, INV-CON-42; epoch field `development_epoch`, OD-CON-24) | required for `dev.*` | [ARCH] (DIST §2.1 L55) |
| 15 | `trace` | `TraceContext` (SEAM-18) | `parent_untrusted = 1`; the card starts its own root span | [PROPOSED] (SEAM-18 §3.13) |
| 16 | `body` | `{1: inline bstr ≤ 65 536}` or `{2: length uint, 3: ? sha256 bstr .size 32}` | streamed bodies follow as `DATA` | [PROPOSED] |

[PROPOSED] (#1160, lane nv-stx3) `pending_operations` idempotency keys are 16-128 bytes (§3.11.1).

[PROPOSED] (#1296 T6a; keys by nv-stx3's ruling, 8 November 2026) Key 14 `DevBinding` is `{1: node_id id128, 2:
binding_generation uint ≥ 1, 3: principal id128, 4: dev_session_id id128, 5: development_epoch uint ≥ 1, ? 6:
grant_id id128 (non-zero; required by process-affecting operations only), 7: ttl_ms 1 000-900 000}`. Key 14 is
present exactly when key 8 is a named `dev.*` operation; otherwise the request is malformed. An unknown key inside it
is refused, never ignored: it carries authority, so a new key comes with a new feature bit
(`nv_stx_console_proto::envelope::DevBinding`).

#### 3.11.2 `channel-response`

| Key | Field | Type | Rule |
|---|---|---|---|
| 1 | `request_id` | id128 | echo |
| 2 | `http_status` | uint | status the node route returned |
| 3 | `error` | `? ErrorStatus` (SEAM-20) | code, kind, retry, effect, reconcile ref; the JSON problem document is the body |
| 4 | `headers` | allowlist `etag`, `location`, `idempotent-replayed`, `retry-after`, `content-type` | |
| 5 | `operation_id` | `? id128` | link for long operations |
| 6 | `body` | as request key 16 | |

```rust
// crates/nv-stx-console-proto/src/envelope.rs (sketch)
pub enum ChannelOp { Http { method: HttpMethod, path: RoutePath, query: Option<String> }, Named(OpName) }
pub struct RequestBinding {
    pub target: NodeId,
    pub binding_generation: ConsoleBindingGeneration,
    pub credential_generation: CredentialGeneration,
    pub delegation_revision: u64,
    pub action_group: ActionGroup,
}
pub struct ChannelRequest {
    pub request_id: RequestId, pub seq: u64, pub binding: RequestBinding, pub op: ChannelOp,
    pub operation_key: Option<IdempotencyKey>, pub expected_revision: Option<String>,
    pub headers: SmallVec<[(AllowedHeader, String); 4]>, pub ttl_ms: TtlMs,
    pub on_behalf_of: Option<AuditPrincipal>, pub dev: Option<DevBinding>,
    pub trace: TraceContext, pub body: BodyDescriptor,
}
pub struct ChannelResponse {
    pub request_id: RequestId, pub http_status: u16, pub error: Option<ErrorStatus>,
    pub headers: SmallVec<[(AllowedHeader, String); 4]>, pub operation_id: Option<OperationId>, pub body: BodyDescriptor,
}
pub enum BodyDescriptor { Empty, Inline(Bytes), Streamed { length: u64, sha256: Option<[u8; 32]> } }
```

[PROPOSED] (#1175, lane nv-stx3) **SEAM-23:**
- Rulings RN-1 to RN-3, as in the renew plan.
- HTTP method codes for request key 8: 1 GET, 2 HEAD, 3 POST, 4 PUT, 5 PATCH, 6 DELETE.
- An empty body is `{1: h''}`. Request key 16 and response key 6 are required.
- Headers are required, with `[]` for none. A header name appears at most once, and values contain no CR or LF.
- A path is visible ASCII, with no `?` or `#` and no `.` or `..` segment.
- A named operation matches `[a-z0-9._-]`.
- `expected_revision` is non-empty and safe to use as a header value.
- The ErrorStatus CBOR form (fields 1-7, only with status ≥ 400).
- `pop_sig` is 1-72 bytes, and every chain entry is non-empty.
- Keys 13, 14 and 15 listed in key 0 give `UnknownCriticalKey`.
- §11.1 points at `ct_con_41_envelope`.

### 3.12 Card authorization of channel requests

Every console-originated `REQUEST` passes these checks in order on the card; the first failure answers with the
listed code and the request is not dispatched [ARCH] checks (ADMIN §1.3 L65; DIST §4 L115; ADMIN §9.5 L336);
order and codes [PROPOSED]:

| # | Check | Failure code |
|---|---|---|
| 1 | Session is authenticated (mTLS) and the binding is `Active` (`Transferring`: only group `observe`) | `CON_BINDING_STALE` |
| 2 | `target == self.node_id` | `CON_TARGET_MISMATCH` (audit: possible cross-card replay) |
| 3 | `binding_generation`, `credential_generation`, `delegation_revision` equal current; credential generation above `revoked_credential_floor` | `CON_BINDING_STALE` / `CON_CREDENTIAL_REVOKED` |
| 4 | `seq` greater than the last seen; `request_id` not in the session's last 4 096 IDs | `CON_REPLAY_REJECTED` |
| 5 | Local deadline from `ttl_ms` not passed | `CON_REQUEST_EXPIRED` |
| 6 | Route exists, is node authority, `channel_delegable`, tagged with `action_group` (SEAM-17 registry); or the op is a console-originated `con.*` operation of §3.13 with its fixed group; or it is a named `dev.*` operation this card serves (SEAM-17 §3.18.4), in group `dev`. As built (#1313 T6c): a `dev.*` op needs the session to have negotiated `channel.dev` (HELLO_ACK key 12) and the binding's own `console_role` (`0x8021` key 16, never the HELLO_ACK's) to be `pdk`. A node route in group `dev` needs the same gate, and a `dev_only` route is never dispatched as a route (#1648) | `CON_ACTION_NOT_DELEGATED`; cluster route ⇒ `CON_AUTHORITY_MISMATCH` |
| 7 | `action_group` in the effective delegated set | `CON_ACTION_NOT_DELEGATED` |
| 8 | Group `dev`: mode `Development`, `dev.development_epoch == current`, session grant valid (SEAM-17). As built (#1313 T6c), a `dev.*` op's `DevBinding` (request key 14) is checked in this order: `node_id` is this card; `binding_generation` equals request key 4; the node is in `Development` at `development_epoch` now (read per request, never from the HELLO); the deadline, receipt + min(key 12, key 14 `ttl_ms`), has not passed. A node route in group `dev` carries no key 14 and needs `Development` at its session's epoch (#1648) | `CON_TARGET_MISMATCH` / `CON_BINDING_STALE` / `CON_MODE_EPOCH_STALE` / `CON_REQUEST_EXPIRED`; `MGT` codes |
| 9 | Mutation without `operation_key` | `ERR_IDEMPOTENCY_KEY_REQUIRED` |
| 10 | Dispatch into the node router with role `node.console-delegate` (SEAM-14 §3.19) and `origin = console_channel` (SEAM-17), `on_behalf_of` audit-only; route handlers apply their own checks (generations, If-Match, package verification) | route's own codes |

[PROPOSED] As built (#1242, WP-D1-01 C3, lane nv-stx4; `services/nv-stx-agent/src/mgmt/console/delegation.rs`): the
stream and `seq` half of check 4 is a protocol check, not a refusal. A console `REQUEST` opens an odd stream, strictly
increasing per session, and its `seq` strictly increases from 1. Anything else, or an envelope that does not decode,
is `SESSION_ERROR(ERR_MALFORMED_MESSAGE)` and the session closes. Check 4's RESPONSE refusal `CON_REPLAY_REJECTED`
covers only a `request_id` among the session's last 4 096. Check 7 exempts `con.delegation.update`, the operation that
sets the effective delegated set.

```rust
// services/nv-stx-agent/src/console/authorize.rs (sketch)
pub fn authorize(req: &ChannelRequest, s: &SessionState, b: &BindingRecord, mode: &ModeView,
                 routes: &RouteRegistry, now: MonoMs) -> Result<Dispatch, NvStxError> {
    // SEAM-23 INV-CON-15: target, generations, replay, expiry before any route lookup.
    // SEAM-23 INV-CON-14: only channel_delegable node-authority routes; never local-only or recovery.
    // SEAM-23 INV-CON-29: dev.* only in Development with a matching epoch; no mode-changing operation exists.
    todo!()
}
```

[PROPOSED] (#1678, nv-stx3's SEAM-17/23 ruling C1-C4 and a-d; on main at f94ffd474) `system.trust.get` is
`channel_delegable` in group 1 `observe`; `system.trust.update` stays undelegable (SEAM-17 §3.12). Check 6 admits it
with no code of its own: any compiled node-authority `channel_delegable` row is admitted by (method, path) under exactly
its group (a cluster-only row is `CON_AUTHORITY_MISMATCH`, anything else `CON_ACTION_NOT_DELEGATED`). At step 10 the
card's console dispatch answers an admitted `GET /v1/system/trust` with the local route's body byte for byte: 200, the
`TrustView`, `application/json` and the generation `ETag`; with no packages store, the source-none view, as the local
route answers. Tests: CT-MGT-69's off-card half
(`ct_mgt_69_a_channel_request_is_served_only_for_a_delegable_row_in_its_group`) and
`the_channel_trust_get_answers_what_the_local_route_answers`. No cluster-only row exists on main, so the
`CON_AUTHORITY_MISMATCH` arm is untested.

### 3.13 Events and card-originated operations

`EVENT` frames (card → console, stream 0, coalesced, at most 10 per second; a `Coalesced{dropped}` event reports
drops) [PROPOSED]:

| Code | Event | Fields |
|---|---|---|
| 1 | `Readiness` | readiness summary (as HELLO key 20) |
| 2 | `ModeChanged` | `mode`, `development_epoch` [ARCH] mode visible in channel status (PDE §3 L60) |
| 3 | `OperationUpdate` | `operation_id`, state, `progress_permille`, terminal error |
| 4 | `InventoryChanged` | `inventory_revision`, `capabilities_digest` |
| 5 | `UploadProgress` | `upload_id`, verified bytes |
| 6 | `CoreRestartImminent` | `upgrade_id` (`OperationId`, `op_…`, of the SEAM-19 `CoreUpgrade` record, §3.3) (best effort before the updater restarts the core) |
| 7 | `CredentialInstalled` | `credential_generation` |
| 8 | `BindingNotice` | binding state change made locally (revoke, transfer start, unregister; (0.5) transfer abort or expiry) |
| 9 | `Coalesced` | `dropped` count |

Card-originated `REQUEST`s use `ChannelOp::Named` and only these names: `con.credential.renew` (§3.6.1),
`con.key.rotate` (§3.6.4), `con.binding.released` (notice before close; (0.5) [PROPOSED] body `{1: reason}`, `reason`
1 `transferred`, 2 `revoked`, 3 `removed`, §3.6.2). The console rejects any other name with
`CON_ACTION_NOT_DELEGATED` [PROPOSED].

Console-originated named operations defined by this seam (all other console-originated requests are node routes or
SEAM-17 `dev.*` operations) [PROPOSED]:

| Name | Group | Effect on the card |
|---|---|---|
| `con.desired_state.put` | `observe` | verify and journal a signed desired-state receipt (§3.15.3); executes nothing |
| `con.transfer.offer` | `transfer` | verify and store an owner-issued transfer authorization (§3.7.2) |
| `con.delegation.update` | `observe` | carries the console's new approval set and proposed `delegation_revision`; the card intersects it with its local ceiling, journals the result in the `0x8021` record (keys 11, 13) and answers with the effective set; the console stores what the card answered. A card-side `nv-stxctl console deny` instead emits `BindingNotice` and the console adopts the card's narrower set |

[PROPOSED] `con.delegation.update` as built (#1242, WP-D1-01 C3, lane nv-stx4; `nv-stx-console-proto` `envelope.rs`):
- **Bodies.** The request body is `{1: [+ uint] approval set (§3.5.3 codes, strictly ascending), 2: uint proposed
  delegation_revision}`. The 200 body is `{1: [* uint] effective set (approval ∩ the card's key-12 ceiling, strictly
  ascending, possibly empty), 2: uint delegation_revision}`. The highest key of both is 2. The console waits 30 s
  (`ttl_ms`) for the answer.
- **The card.** Under the journal lock, the card applies a proposed revision of current + 1 by journalling the
  `0x8021` update (key 11 the effective set, key 13 the proposed revision, every other key kept) and the
  `con.delegation.updated` audit record (0x000B0004, SEAM-18) in one batch; with no audit record, nothing is
  journalled. A proposed revision equal to the current one, whose effective set equals the stored key 11, is an exact
  replay: the same answer, nothing journalled. Anything else is `CON_BINDING_STALE`. The session's own checks use the
  new set and revision from the next request, once the batch is durable.

### 3.14 Flow control, queues, heartbeat and reconnect

#### 3.14.1 Flow control [PROPOSED]

Byte windows apply to `DATA` only: per stream initial 1 MiB, per session 8 MiB, replenished by `WINDOW_UPDATE`.
Control frames are not window-limited but bounded by stream concurrency. The sender schedules control frames ahead
of `DATA` so a large transfer never delays a cancel, ping or small request.

[PROPOSED] (#3816, merge daecee81f4; `services/nv-stx-agent/src/mgmt/console_channel.rs` on main) **Card output and
the h2 window, as built.** The card does not serve the `nvcc/1` byte windows above yet: it refuses a console
`WINDOW_UPDATE` with `ERR_UNSUPPORTED` (R-C3, L1725-1727). Its output is bounded by h2's own stream flow control,
whose window sizes #3816 leaves unchanged.

- **RESPONSE.** A RESPONSE to a console REQUEST is never queued past the stream's send capacity. It reserves capacity
  and waits on h2 `poll_capacity` while the capacity is 0. Each time, it hands h2 at most the granted capacity, so a
  frame larger than the whole window goes out in pieces (`Session::respond`, L1172-1224). A `dev.dumps.fetch` chunk's
  RESPONSE is about 61.5 KB against h2's default 65,535-byte window. The console's `FrameReader` reassembles frames
  across DATA frames from the byte stream (`services/nv-stx-console/src/api/channel.rs` L806-846).
- **Wait bound.** The session's dead-console limit, 3 × the HELLO_ACK heartbeat (`SILENCE_HEARTBEATS`, L103;
  `silence`, L1375), bounds the wait. It counts the total time for the whole frame, not time without progress. When
  it passes, the card resets the stream, closes the session with `Close::Backpressure` and reconnects. A RESPONSE that
  had to wait refreshes the session's last-seen time, since a console that returns window is reading (L1715-1722).
- **Nothing else meanwhile.** While a RESPONSE waits, the session loop handles nothing else: no PING, no release
  notice, no renewal. The wait is inline in the loop, like the handler's other awaits (#3816 review L2).
- **Session frames and card REQUESTs** keep the 16 KiB `OUTGOING_LIMIT` count (L107). They are queued at once, and
  once more than 16 KiB sits past the send capacity the session closes `backpressure` (`send_frame_on`, L1136-1170).
  The card limit "close after 16 KiB of data buffered past the send capacity" (#1171, §3.8) no longer applies to a
  RESPONSE.
- **Log.** The close's WARN `nvcc/1 channel closed` (cause `backpressure`, L877-886) carries five members of SEAM-18
  §3.4's `f` object:
  - `f.frame_type`;
  - `f.frame_len`, header included;
  - `f.capacity`;
  - `f.queued`: the bytes past the capacity for a session frame, or the RESPONSE's bytes not yet handed to h2;
  - `f.waited_ms`: 0 for a session frame (`Backlog`, L638-651).

The on-card trigger of the 26a run 3 close (a console window update arriving late) is a hypothesis until 26a run 4.

#### 3.14.2 Queues

| Queue | Bound [PROPOSED] | On full |
|---|---|---|
| Console per-device outbound requests | 64 requests or 32 MiB of inline bodies | new work waits in the job scheduler (state `waiting`, reason `ChannelBusy`); nothing is dropped silently |
| Card concurrent console-originated streams | 16 | `RESPONSE` with kind `overloaded` (as `ADM_OVERLOADED`): `CON_CHANNEL_BUSY` |
| Card concurrent card-originated streams | 4 | card defers |
| Concurrent artifact transfers per card | 2 | job scheduler waits |
| Card event backlog | 256 events | coalesce |

[ARCH] Revocation fences queued commands (ADMIN §1.3 L68): on revoke, transfer completion, mode change or binding
generation change, the console discards the device queue and every queued request becomes `CON_BINDING_STALE` or
`CON_MODE_EPOCH_STALE` in the job record (mechanism [PROPOSED]). The console never holds a queue of raw commands for
a disconnected card: it holds desired state and recomputes the next request after reconnect (§3.21), so stale
queued commands cannot be replayed [PROPOSED].

#### 3.14.3 Heartbeat

`PING` after `heartbeat_ms` (default 30 s) of send-idle; the peer answers `PONG`; three missed intervals (90 s)
close the session. This gives at most one channel wakeup per 30 s when idle, inside the enrolled maintenance
envelope [ARCH] separately measured enrolled envelope (MVP §3 L200; ADMIN §1.2 L54); values [PROPOSED].

#### 3.14.4 Card channel state machine and reconnect

```mermaid
stateDiagram-v2
  [*] --> Disabled
  Disabled --> Connecting: binding active and channel enabled
  Connecting --> Handshaking: TCP+TLS ok
  Connecting --> Backoff: connect/TLS failure
  Handshaking --> Connected: HELLO_ACK accepted
  Handshaking --> Backoff: rejected (transient)
  Handshaking --> Revoked: CON_CREDENTIAL_REVOKED / CON_BINDING_STALE
  Handshaking --> CredentialExpired: ID_CERT_EXPIRED
  Connected --> Backoff: transport lost, GOAWAY, missed heartbeats
  Connected --> Revoked: SESSION_ERROR revoked
  Connected --> Backoff: SESSION_ERROR revoked for an older generation of the binding (0.5)
  Backoff --> Connecting: timer
  Revoked --> Connecting: local re-authorization succeeded
  CredentialExpired --> Connecting: local re-authorization succeeded
  Connected --> Disabled: local channel disable or unregister
```

Backoff [PROPOSED]: initial 1 s, multiplier 2, cap 300 s, full jitter; reset after 60 s connected; `GOAWAY.retry_after_ms`
is honoured when larger. SEAM-17's `ChannelState` projection maps `Connecting`/`Handshaking` → `connecting`,
`Backoff` → `backoff`, `Revoked` → `revoked`, `CredentialExpired` → `credential_expired` (new value; §13).

#### 3.14.5 One session per device

[PROPOSED] At most one active session per binding. The console store holds `DeviceSessionLease {node_id, replica_id,
session_id, lease_generation, expires_at}` renewed every 10 s; a replica writes rollout state for a device only
under its current lease generation; a newer HELLO for the same device on any replica supersedes the older session
(`GOAWAY` reason `superseded`). The card likewise closes an older connection when a new HELLO_ACK succeeds.
This is how HA replicas act as one logical owner [ARCH] (ADMIN §1.3 L68).

#### 3.14.6 Channel limits (negotiated as the minimum of both offers) [PROPOSED]

| Limit | Default | Hard cap |
|---|---|---|
| `max_frame_body` | 256 KiB | 1 MiB |
| Inline body | 64 KiB | 64 KiB |
| Console-originated concurrent streams | 16 | 64 |
| Card-originated concurrent streams | 4 | 8 |
| Stream window / session window | 1 MiB / 8 MiB | 4 MiB / 32 MiB |
| Request `ttl_ms` | 60 000 | 900 000 |
| Handshake (TCP+TLS+HELLO) | 10 s (SEAM-12 `mgmt`) | 30 s |
| `GOAWAY` drain | 30 s | 120 s |

[PROPOSED] (#1160, lane nv-stx3) The §3.14.6 limits map is keyed 1-9 in table order, all required, each from 1 up to its hard cap; `max_frame_body` starts at 16 KiB.

### 3.15 Console registry

[ARCH] The console records immutable device identity, binding generation, observed capabilities, last contact and
per-card desired/effective state; list/get and actions require explicit device-management grants; an unreachable
card stays stale/unreachable rather than implicitly removed (ADMIN §1.3 L64). Desired state is revision-checked
(ADMIN §1.3 L64); configuration resources report desired separately from effective, observed generation and
failure reason (ADMIN §3 L103).

#### 3.15.1 `RegisteredDevice` (`schemas/records/con/registry.v1.cddl`) [PROPOSED]

| Field | Type | Meaning |
|---|---|---|
| `device_id` | `NodeId` | immutable |
| `console_id` | `ConsoleId` | |
| `fingerprint` | `nvfp1:` string | of the current `MK` |
| `mk_spki_sha256` | 32 B | |
| `key_epoch` | u64 | |
| `binding_id` | `ConsoleBindingId` | card's record ID |
| `binding_generation`, `credential_generation`, `delegation_revision` | u64 | current |
| `credential_serial`, `credential_not_after` | bytes ≤ 20, timestamp | |
| `revoked_credentials` | bounded list of generations and serials | floors (SEAM-13 §3.3 "console keeps its own copies") |
| `delegated_actions` | set of `ActionGroup` | effective |
| `registration_state` | `Registered` \| `Transferring` \| `Transferred` \| `Revoked` \| `Removed` | |
| `liveness` | `NeverConnected` \| `Connected` \| `Stale` \| `Unreachable` | `Stale` after disconnect or missed heartbeats; `Unreachable` after `device.unreachable_after_s` (default 1 h); never auto-removed [ARCH] (ADMIN §1.3 L64) |
| `last_contact_at`, `last_session` | console time, `ChannelSessionId` + replica | |
| `observed` | `DeviceObserved` | latest HELLO and fetched documents |
| `desired` | `DeviceDesiredState` | revisioned |
| `effective` | per desired item: rollout state, observed generation, reason, operation IDs | |
| `groups`, `labels` | `DeviceGroupId` set; map ≤ 32 entries | scheduling and selection only. A device may name only a live group: a PATCH naming any other is refused as a malformed `groups` field with nothing written. Deleting a group that a device names is 409 `CON_TARGET_INELIGIBLE` (#1416) |
| `revision` | u64 (ETag) | |
| `registered_at`, `approved_by` | | audit links |

`DeviceObserved` fields: `authority_scope = node`; `mode`; `development_epoch`; `loaded_core` digest and
`core_generation`; platform facts from `/v1/capabilities` (triple, CPU features, glibc, kernel, OS, BSP, DOCA, card
SKU/PSID); admitted roles and their readiness as reported by the card (display and target selection only, never
authority); topology tags as reported (scheduling hint) [ARCH] rack tags never authorize access (DIST §4 L113);
installed and staged artifacts with kind, digest, state and generation; the card's selected profile identity, claim
coverage and negotiated capabilities as published in `/v1/capabilities` [ARCH] exposed in enrollment from M1
(MVP §4 L345); `capabilities_digest`; `inventory_revision`; `as_of`.

[PROPOSED] Delegation change as built (#1244, WP-D1-01 T5b, lane nv-stx4; `services/nv-stx-console/src/api/enroll.rs`
`patch_device`, `api/channel.rs`):
- **The PATCH.** `PATCH /v1/system/registered-devices/{device_id}` accepts `delegated_actions` (1..=8 `ActionGroup`
  names) beside labels and groups, under the same `If-Match: "r<revision>"`. The set must lie within the card's
  `requested_actions`, else `CON_ACTION_NOT_DELEGATED` with nothing written. A second change while one is pending is
  `CON_CHANNEL_BUSY`, and a revoked or removed device is 409 `CON_CREDENTIAL_REVOKED`.
- **Pending first.** The change is stored as the device's `pending_delegation` `{approval, proposed}` at the stored
  `delegation_revision` + 1 and narrows the console's own use of the device at once. The registered-devices view
  shows `pending_delegation` while the card's answer is not stored.
- **Live session.** The console sends the change as `con.delegation.update` (§3.13). The card's 200 answers 200 with
  its effective set and the new revision. Its refusal is relayed and the pending change cleared. A timeout or a
  disconnect answers 202 with the change still pending, before the HTTP deadline.
- **Stale refusal.** `CON_BINDING_STALE` on a first send (key 6 the stored revision) and `ERR_OUTCOME_UNKNOWN` are not
  refusals: the card may already hold the change from an older session whose answer was lost. The change stays
  pending, the session closes and the next HELLO's revision settles it. A stale refusal of the replay (key 6 =
  proposed) is a refusal.
- **No session.** A narrowing answers 202 pending and is sent after the card's next HELLO. A widening is
  `CON_CHANNEL_DISCONNECTED` with nothing written.

#### 3.15.2 `DeviceDesiredState` [PROPOSED] (scope OD-CON-10)

Only node-authority items, each applied through ordinary node operations over the channel:

| Item | Type | Applied through |
|---|---|---|
| `core` | `Option<ArtifactDigest>` | uploads (`artifact_kind = core`) + `S/upgrades` |
| `staged` | set of `ArtifactDigest` | uploads + package registration |
| `installations` | list of `{package_id, artifact_digest, desired_state: Enabled \| Disabled \| Absent, config: Option<ConfigDocRef>}` | `S/plugin-installations` (system scope on the node) |
| `node_config` | `Option<{document_digest, revision}>` | node `S/config` validate/apply and node `/network-config` (never the channel's own management address, §3.5.3) |
| `revision`, `source` (`Manual` \| `Job(dj)`), `signature` | | |

[ARCH] The desired state the agent receives after enrollment covers networking, tenant/namespace lifecycle,
endpoints, shared pool and service assignments, storage and lock policies, keys, identity, certificates, backup,
observability, updates and instance site/rack/server/power tags; secrets use namespace-protected references and
delivery channels; an authorised reapplication of earlier settings cannot weaken active retention or revive fenced
ownership and is a new configuration change, not a rollback (MVP §15 L1027). One enrollment/configuration workflow
selects LB, storage and KMS roles and their namespace assignments (MVP §3 L218). The architecture does not say which
authority signs each part. [PROPOSED] (OD-CON-10) The console registry holds only the node-authority part; the rest
reaches the card through the cluster authority, because the channel may not carry cluster operations
(DIST §4 L115) and registration grants no tenant, cluster or role authority (DIST §5 L129; DIST §3 L88;
ADMIN §1.3 L68):

| MVP §15 L1027 item | Carrier |
|---|---|
| updates (core, staged artifacts, system installations) | console `DeviceDesiredState` (`core`, `staged`, `installations`) |
| node networking, instance site/rack/server/power tags | console `DeviceDesiredState.node_config` → node `S/config`, `/network-config` (group `node_config`); tags accepted at enrollment and later changed only by audited updates (MVP §11 L776; MVP §16 L1091) |
| tenant/namespace lifecycle, endpoints, shared pool and service assignments, role selection (MVP §3 L218), storage and lock policies, keys, backup, observability | cluster authority (CP-023/CP-019, SEAM-17, SEAM-11); a console client changes them only by calling the cluster API with a cluster-authority session, never as console registry state |
| identity, certificates | SEAM-13 issuance after `nv-stx-verifier` admission; the console issues only its own management credential |

A compromised package can be suspended centrally without erasing the owner's desired configuration [ARCH]
(MKT §13 L665). [PROPOSED] Likewise the console keeps a `DeviceDesiredState` item that names a revoked digest, shows
the suspension reason in the device's `effective` entry and never re-delivers that digest until the desired state
is changed.

[PROPOSED] As built (#1287, WP-D1-01 T5, lane nv-stx4; on main through #1316 at 6685fa674;
`services/nv-stx-console/src/api/desired.rs`), `GET` and `PUT /v1/system/registered-devices/{device_id}/desired-state`
(`console:devices.admin`):
- **View.** `{node_id, revision, source, core?, staged, installations, node_config?, receipt?,
  desired_state_revision_seen?}`. A device never `PUT` answers revision 0 and no items, and `source` is `manual` (a
  job's write is a later slice). `receipt` and `desired_state_revision_seen` are §3.15.3's.
- **PUT.** `If-Match: "r<revision>"` is required: missing is 428 `ERR_PRECONDITION_REQUIRED`, any other value 412
  `ERR_REVISION_CONFLICT`. The body replaces the whole document and unknown fields are refused. Digests are `sha256:`
  plus 64 lowercase hex, `package_id` is a package manifest name, and there are at most 64 `staged` and 64
  `installations`, one per package. An installation is `{package_id, artifact_digest, desired_state}`: its `config`
  is not accepted until `ConfigDocRef` is defined. A revoked or removed device is 409 `CON_CREDENTIAL_REVOKED`. A
  re-registration of the node keeps the document at its revision.
- **Durability and audit.** The record at revision + 1 and its C1 record `con.desired_state.updated` (SEAM-17 audit
  code 21, details `from_revision`/`to_revision`) are one durable batch before the answer.

#### 3.15.3 Desired-state receipts [PROPOSED] (OD-CON-10)

[ARCH] After enrollment the agent receives signed, versioned desired state (MVP §15 L1027). Each accepted
`DeviceDesiredState` revision is signed by the console desired-state key as COSE_Sign1 over its deterministic CBOR
and sent as the console-originated named operation `con.desired_state.put` (group `observe`, feature
`channel.desired-state-receipt`). The signed payload binds `{console_id, node_id, binding_generation, revision,
issued_at_ms (informational), digest of the DeviceDesiredState CBOR, alg}`. The card verifies the signature against
the pinned key, rejects a receipt whose `console_id`, `node_id` or `binding_generation` differs from its binding
(`CON_BINDING_STALE`) or whose `revision` is not greater than the last accepted one (`CON_REPLAY_REJECTED`),
journals the revision number and digest in the binding record (key 19), answers with an ordinary `RESPONSE` and
reports the revision in HELLO key 24. The card executes nothing from the receipt; every change still arrives as an
authorized node operation (§3.12). The replay/rollback rule follows the architecture's pattern for signed records
pinned through enrollment (MVP §10 L728, stated there for KMS records); applying it here is [PROPOSED].

### 3.16 Package sources, import and the console cache

[ARCH] The console downloads exact compiled releases from the marketplace, an enterprise registry or an imported
offline bundle, verifies them and keeps a bounded cache (MVP §15 L1033; DIST §4 L107-L113). On the console
authority `POST /v1/system/plugin-packages` requests import of an exact release/digest from a configured
marketplace/private-registry source and returns `/v1/operations/{operation_id}`; source credentials are write-only
scoped references; source/destination/redirect policy and transfer budgets prevent an unrestricted URL fetcher;
offline imports use the upload contract (ADMIN §5.2 L198-L200). Releases are digest-identified on an
OCI-compatible registry with ORAS, with enterprise mirrors and offline export/import (MKT §13 L628). Offline
bundles carry artifacts, trust evidence and expiry/freshness; the last synchronization and a maximum age are
enforced (MKT §13 L667). Only globally admitted immutable code may share a code cache, never customer data,
plugin state or secrets (DIST §4 L119; MVP §6 L490). Signer identity, build provenance and update freshness are
distinct checks and every applicable one is required; a signed plugin can still be malicious (MKT §2 L66;
MKT §13 L661: expected signer identity/issuer, digest and admitted-builder provenance, not merely a valid signature).
Upload or registration creates no installation or activation; available artifacts are not installed plugins
(MKT §9 L296; MKT §3 L82; CPD §1 L47; ADMIN §1.1 L21). Private/offline import needs no public marketplace account or
public registry membership (MKT §9 L298; MVP §4 L314).

#### 3.16.1 Package sources (`/v1/system/package-sources`) [PROPOSED] (OD-CON-09)

```rust
// crates/nv-stx-console-proto/src/import.rs (sketch)
pub struct PackageSource {
    pub id: PackageSourceId,                 // "po_..."
    pub kind: SourceKind,                    // OciRegistry | HttpsDirectory
    pub base_url: HttpsUrl,                  // https only
    pub allowed_hosts: Vec<HostName>,        // exact names; redirects only within this list
    pub max_redirects: u8,                   // default 3, max 5
    pub credential_ref: Option<SecretRef>,   // write-only reference; never returned (ADMIN §5.2 L198)
    pub tls_trust: TrustRef,
    pub max_artifact_bytes: u64,             // default 2 GiB
    pub max_concurrent_downloads: u8,        // default 4
    pub bandwidth_limit_bytes_per_s: Option<u64>,
    pub revision: u64,
}
pub struct ImportRequest {
    pub source: PackageSourceId,
    pub reference: SourceReference,          // OCI "repo@sha256:<oci-digest>" or relative directory path; tags rejected
    pub expected_artifact_digest: ArtifactDigest, // SEAM-19 artifact_digest
    pub artifact_kind: ArtifactKind,         // SEAM-19 enum
}
```

Rules: import is of an exact release by digest [ARCH] (ADMIN §5.2 L198; DIST §4 L113) with no silent latest-version
change (MVP §15 L1079); the console therefore rejects a mutable tag or a reference without a digest
(`CON_IMPORT_REFERENCE_MUTABLE`) [PROPOSED] (DIST §4 L119 forbids mutable tag resolution on the card; this extends
the rule to the console). Egress uses SEAM-12 entries E-17/E-18 only. MKT §9 L352 illustrates a tenant-facing
reference pinned by release digest (`registry.example/nv-stx/ocr@sha256:<release-digest>`); how that release digest
relates to the OCI manifest digest a registry resolves is OD-CON-26.

#### 3.16.2 Import pipeline

```mermaid
stateDiagram-v2
  [*] --> Pending: POST S/plugin-packages (operation)
  Pending --> Downloading: slot available
  Downloading --> Verifying: all blobs fetched within budget
  Downloading --> Failed: size/redirect/host/budget violation
  Verifying --> Cached: precheck passes
  Verifying --> Failed: precheck fails (DEP_* code recorded)
  Cached --> [*]
  Failed --> [*]
```

Download, assembly and verification are streamed, never buffering whole artifacts in memory [ARCH] streamed
verification (MVP §3 L204). [PROPOSED] For an OCI source the console fetches the OCI manifest by digest, the blob
carrying the nv-stx `manifest.json` and each file blob, and writes the canonical `.nvx` byte stream (SEAM-19 §3.14
entry order) to the cache; the identity check is `artifact_digest` (SEAM-19: `"sha256:" + lowercase hex(SHA-256(JCS(manifest.json)))`; Rust type `ArtifactDigest` from `nv-stx-types`, SEAM-02 §3.7b)
equal to the expected digest. The OCI layout and media types are SEAM-19's proposed OCI projection (SEAM-19 §3.14,
OD-DEP-07): an OCI image manifest with `artifactType = application/vnd.nv-stx.artifact.v1`, a config blob holding
`manifest.json` (`application/vnd.nv-stx.manifest.v1+json`), one layer per file (title annotation = path) and
signatures attached as referrers; the OCI digest is only a transport handle. Which registry products and auth schemes
are supported is not in the architecture beyond "OCI-compatible registry with ORAS" (MKT §2 L65; MKT §13 L628):
qualify those in M0 against the selected registries (OD-CON-26).

#### 3.16.3 Console precheck

The console runs the SEAM-19 verification steps 2-14 with `nv-stx-package` against its own trust policy (a copy
administered on the console authority, `/v1/system/trust`) and records a `ConsolePrecheck` [PROPOSED]. The precheck
selects compatible artifacts and filters targets; it is never authority: every card re-verifies under its own
mode-bound policy [ARCH] (MVP §15 L1033; ADMIN §1.3 L72; DIST §4 L121; COV §5 L148).

[PROPOSED] (as built, #2124, lane nv-stx, S4.26 slice 1) **The trust a production console prechecks with.**
- **Source.** Uploads and imports use the console's stored `S/trust` policy, through `precheck_trust`
  (`services/nv-stx-console/src/api/packages.rs` L546-559, shared by `import.rs`), with the console's clock read
  once per precheck.
- **Freshness.** The policy counts only while its freshness holds at that time (INV-CON-53, `verify` L589-593).
- **Fail closed.** Stale or absent trust is no trust, and the precheck refuses at SEAM-19 step 10 with
  `CON_UNSIGNED_REJECTED`. A store that cannot be read refuses the precheck with `ERR_DEPENDENCY_UNAVAILABLE`, never
  "no policy".
- **PDK role.** A PDK console prechecks in `Development` mode with no trust.
- **Not authority.** The precheck stays non-authoritative (INV-CON-20).

#### 3.16.4 Cache entries

| Field | Type | Meaning |
|---|---|---|
| `artifact` | `ArtifactDigest` | identity |
| `stream_sha256`, `size` | 32 B, u64 bytes | exact cached byte stream sent to cards (resume needs identical bytes) |
| `kind`, `release` | SEAM-19 | |
| `precheck` | `{signature_status, provenance_status, development_only, trust_generation, verified_at}` | |
| `visibility` | `GlobalAdmitted` \| `Development` (PDK role only) \| `Scoped(TenantId)` | sharing rule [ARCH] (DIST §4 L119) |
| `pinned_by` | set of `DeploymentJobId` | eviction barrier |
| `source`, `imported_at`, `last_used_at` | | |

Cache policy [PROPOSED] (OD-CON-17): default capacity 20 GiB; LRU among unpinned entries; an entry referenced by
a non-terminal job or an in-flight transfer is never evicted [ARCH] cache eviction cannot free an in-flight transfer
(DIST §4 L119); retention is a capacity policy, never historical-provider retention [ARCH] (ADMIN §5.2 L202). A
`production` role console rejects unsigned or `development_only` uploads with `CON_UNSIGNED_REJECTED`; a `pdk` role
console accepts them with visibility `Development` and deploys them only to cards reporting mode `Development`
[PROPOSED]; the card decides admission in every case [ARCH] (DIST §4 L121).

Trust freshness [ARCH]: already admitted releases need no live registry lookup per request, but new installations
and updates require valid policy; offline operation shows the last synchronization and enforces the selected
maximum age; confidential deployments use `FreshnessProvider` so restoring an old policy snapshot cannot silently
revive a revoked release (MKT §13 L667). [PROPOSED] The console records `trust_synced_at` and the configured
`trust.max_age_s` (equal to SEAM-19 `freshness_max_age_s`, an M0 value; proposed starting point 7 d) on `S/trust`; a job whose production artifact
has trust evidence older than that age does not start new `Downloading` steps (`DEP_REVOCATION_STALE` carried in the
job item), while the card still applies its own freshness check (SEAM-19 verification step 12).

[PROPOSED] (#2158 13c989b41, lane nv-stx3, F3 of #2150; SEAM-23 owner ruling, 13 November 2026; INV-CON-53)
**`S/trust` freshness comes only from a trust-root-signed timestamp.** Before #2158, the console's `PUT
/v1/system/trust` accepted a hand-edited `freshness` block and set `trust_synced_at` from its own clock.
- **Carriage.** The DSSE envelope `application/vnd.nv-stx.trust-timestamp.v1+json` travels in the header
  `X-Nv-Stx-Trust-Timestamp` as unpadded base64url of its JSON bytes. The body stays the bare policy, so `GET`, the
  record and `policy_sha256` do not see it.
- **When it is required.** For a first policy, and whenever `freshness` differs from the stored one.
- **What must hold.**
  - The envelope verifies against the STORED policy's roots; for the first policy, the new policy's own roots (the
    operator anchor).
  - The verified block equals the body's `freshness` exactly.
  - Its `sequence` is above the stored one, else `DEP_ROLLBACK_REFUSED`.
  - Its `issued_at_s` is at most 300 s ahead of the console clock (`MAX_ISSUED_AHEAD_S`).
- **Refusals.** A missing, repeated, undecodable or unverifiable header, or a mismatch, is the field problem
  `freshness`, with nothing written.
- **Unchanged freshness.** It needs no header (a publisher-only edit, say). One sent anyway must still verify and
  match.
- **The sync time.** `trust_synced_at` is the verified timestamp's `issued_at_s`, never the console's clock. It is
  kept as stored when `freshness` did not change.
- **CLI.** `nv-stxctl console trust set --file <policy> --if-match <generation> --timestamp <envelope>` sends the
  header (`services/nv-stx-console/src/api/trust.rs` module notes; `tools/nv-stxctl/src/console.rs`).

The trust model of SEAM-19 §3.15 (operator ruling M1, 13 November 2026) applies to `S/trust` too. Root rotation is
authorised by whoever holds `console:trust.admin`. The timestamp guards against replay and rollback of an older trust
snapshot, not against a hostile trust administrator. Cross-signed rotation is a recorded future hardening item with no
code today.

Offline bundles [PROPOSED] (OD-CON-08): the exported directory holds one `profile` artifact (SEAM-19 kind pinning
exact digests), the referenced `.nvx` artifacts and a trust timestamp envelope; `nv-stxctl console packages
import-dir` uploads each through the console's `S/plugin-packages/uploads` and the timestamp through `S/trust`.
The same directory can be uploaded directly to a card through its local package API without any console
registration [ARCH] (ADMIN §1.3 L74). Unsigned offline bundles are development-only [ARCH] (DIST §4 L123). A supplied
offline bundle is available content until explicitly installed; a zero-plugin card reports zero installations and
never creates dummy providers [ARCH] (MVP §20 L1418; ADMIN §1.1 L21).

[PROPOSED] (#1613, WP-D3-29 task 3, card-direct half; lane nv-stx3 as owner, XO GO; on main at c7baa7276) **The
card-direct upload as built: `nv-stxctl plugins import-dir <dir>`** (`tools/nv-stxctl/src/remote/import_dir.rs`), node
authority, over the existing `system.plugin_packages.uploads.*` routes only, with no console registration:
- **Bundle naming.** The directory holds exactly one profile (the one `.nvx` whose manifest `artifact_kind` is
  `profile`), one `.nvx` per pin of that profile (its manifest `dependencies[]`, each matched by digest, name and
  kind) and one `*.dsse.json` trust timestamp envelope. Nothing else is accepted.
- **Refused before any connection** (exit 2, naming the file): a symlink (a symlinked `<dir>` given as `link/`,
  `link//` or `link/.` included), a directory, a FIFO, device or other non-regular file, a non-UTF-8 name, a stray
  file, zero or two profiles, a pin without its file or with another digest, an unpinned `.nvx`, two files with one
  digest, an unreadable artifact or a malformed envelope.
- **Order:** the pins in `dependencies[]` order, then the profile last, each through `plugins upload`'s resumable
  flow on the handle the preflight opened; the first failure stops the run.
- **Trust timestamp:** shape-checked and not sent, because no card route takes the envelope on its own
  (`PUT /v1/system/trust` takes a whole `TrustPolicy`; SEAM-19 §3.14). The JSON summary reports
  `trust.applied=false` with the reason; the card still applies its own step 12 freshness check.
- **Exit:** 0 only when every artifact is `verified`; 15 (`effect = partial`) when one was staged before a failure;
  otherwise the failed upload's own SEAM-20 exit. Nothing is installed or activated (SEAM-19 INV-DEP-07).
The console half (`nv-stxctl console packages import-dir`, through `S/plugin-packages/uploads` and `S/trust`) is
not built yet.

### 3.17 Artifact transfer to a card

[ARCH] The console streams immutable artifacts in bounded resumable chunks; the card tracks verified received
ranges, expected total size/digest, quotas and deadlines in a crash-safe upload journal; the final whole-artifact
digest and all signatures/provenance/compatibility are validated before the artifact is marked verified/staged;
transfers resume by digest and offset (DIST §4 L117; MVP §15 L1033). The card receives bytes through its own API and
never inherits console registry credentials (ADMIN §5.2 L198). Upload routes and their limits are SEAM-17 §3.14.2.

```mermaid
sequenceDiagram
  participant C as nv-stx-console
  participant A as nv-stx-agent
  C->>A: REQUEST POST S/plugin-packages/uploads {artifact_kind, release, expected_digest, total_size} key=k1
  A-->>C: 201 {upload_id, max_chunk_bytes, received: []}
  loop each missing range [off, off+len) with len ≤ max_chunk_bytes
    C->>A: REQUEST PUT S/plugin-packages/uploads/{id}/chunks/{off} (nv-stx-chunk-sha256) BODY_FOLLOWS
    C->>A: DATA × n (≤ max_frame_body each, within windows)
    A-->>C: 200 (range recorded durably) or 409 upload_range_conflict
  end
  Note over C,A: disconnect ⇒ reconnect ⇒ GET …/uploads/{id} ⇒ send only missing ranges
  C->>A: REQUEST POST …/uploads/{id}/complete key=k2
  A-->>C: 202 {operation_id}
  A--)C: EVENT OperationUpdate (verifying → verified | failed)
  C->>A: REQUEST GET /v1/operations/{operation_id} (if no terminal event within ttl)
```

| Rule | Tag |
|---|---|
| The console sends the cached `.nvx` bytes unchanged, so offsets and chunk digests stay valid across reconnects and console restarts | [PROPOSED] |
| Idempotency keys are derived: `"ik_" + Crockford-base32(SHA-256("nv-stx/con/ik/v1" ‖ 0x00 ‖ job_id ‖ node_id ‖ step ‖ be32(attempt)))[0..26]`; the same step after a reconnect reuses the key | [PROPOSED] (SEAM-20 §3.16 format) |
| An expired or failed upload session is replaced by a new reservation (new `attempt`); acknowledged ranges of a live session are never resent | [PROPOSED] |
| Upload completion means verified staging only; installation is a separate operation | [ARCH] (ADMIN §5.2 L200; DIST §2.1 L53) |
| A partial package is never executed | [ARCH] (ADMIN §5.2 L202) |
| A failed upload leaves an inspectable scoped outcome and bounded staging cleanup through the operation/status APIs; the console sends `DELETE …/uploads/{id}` for every session it abandons (job cancel, new `attempt`) instead of waiting for card-side expiry | [ARCH] outcome and cleanup (ADMIN §5.2 L202); explicit abort [PROPOSED] |
| Conflicting chunks are rejected, identical retries are idempotent and verified resume state survives a card restart | [ARCH] (ADMIN §5.2 L202) |
| Staging uses the card's separately bounded staging budget, not the 16 MiB core state | [ARCH] (MVP §3 L197; DIST §4 L119) |

### 3.18 Deployment jobs and rollout

[ARCH] `/v1/system/deployment-jobs` supports list/create/detail and supported cancel/retry with operation links and
per-device outcomes; a job freezes exact artifact digest, target device IDs, allowed action/configuration and
desired generation; it delivers through canonical package/install APIs exposing per-card desired, downloading,
staged, verifying, waiting, active, failed or cancelled state; aggregate completion cannot conceal partial failure
(ADMIN §1.3 L66). The console revalidates the frozen target set and current permissions when each action executes;
rack tags guide scheduling but do not authorize access (DIST §4 L113). Packages go only to cards whose admitted roles
may execute them (DIST §5 L136). Changes that affect active storage use bounded rolling groups with declared minimum
availability and rack/EC/quorum checks; per-card states desired, downloading, verified/staged, installing, waiting,
active, failed, cancelled; cancellation stops future work and does not claim to undo irreversible effects;
activation is an atomic local generation transition; operation/audit records are kept for restart reconciliation
(DIST §5 L138). A failed transfer leaves the active installation unchanged; failure after activation follows
explicit failure/recovery status, never an invented rollback (DIST §5 L140). Appliance updates drain one node at a
time and check spare capacity/quorum (MVP §15 L1081).

#### 3.18.1 Job record [PROPOSED]

```rust
// crates/nv-stx-console-proto/src/rollout.rs (sketch)
pub struct DeploymentJobSpec {
    pub artifact: ArtifactDigest,               // exactly one digest per job
    pub artifact_kind: ArtifactKind,            // SEAM-19
    pub action: JobAction,
    pub targets: TargetSelector,                // resolved and frozen at create
    pub rollout: RolloutPolicy,
    pub admission: ExpectedAdmission,           // Production | Development (each target pinned to its epoch)
    pub desired_generation: u64,                // written into each target's DeviceDesiredState
}
pub enum JobAction {
    Stage,                                      // terminal success = Staged
    Install { create: serde_json::Value },      // SEAM-17 InstallationCreate body, validated at create
    Update { installation_id: InstallationId, patch: serde_json::Value, expected_revision: String },
    SetState { installation_id: InstallationId, desired: DesiredInstallState }, // enable/disable/remove
    CoreUpgrade { drain: bool },                // S/upgrades plan + start; terminal success needs loaded digest
    ServiceUpgrade,                             // S/service-upgrades plan + start + read; see below
}
pub struct TargetSelector { pub devices: Vec<NodeId>, pub groups: Vec<DeviceGroupId>, pub roles: Vec<ServiceRole> }
pub struct RolloutPolicy {
    pub group_size: u16,                        // forced 1 when affects_active_roles (MVP §15 L1081; OD-CON-27), else default 8
    pub rack_serial: bool,                      // default true: a group never spans racks
    pub max_parallel_transfers: u16,            // default 4 per job, staging may run ahead of activation
    pub require_offline_safety: bool,           // forced true when affects_active_roles
    pub group_health_gate_s: u32,               // default 300
    pub pause_on_failure: bool,                 // default true
    pub failure_threshold: u16,                 // default 1 failed device
}
pub struct FrozenTarget { pub node_id: NodeId, pub group_index: u32, pub rack_key: Option<String>,
                          pub expected_mode: NodeModeTag, pub expected_epoch: DevelopmentEpoch }
pub struct DeploymentJob {
    pub id: DeploymentJobId, pub spec: DeploymentJobSpec, pub targets: Vec<FrozenTarget>,
    pub state: JobState, pub revision: u64, pub created_by: PrincipalId, pub operation: OperationId,
    pub counts: StateCounts,                    // per RolloutState
    pub warnings: Vec<ChangeWarning>,           // structured plugin-change warning from the node's validate call (SEAM-16 text)
}
pub struct DeviceRollout {
    pub node_id: NodeId, pub state: RolloutState, pub wait_reason: Option<WaitReason>, pub attempt: u16,
    pub upload_id: Option<PackageUploadId>, pub verified_bytes: u64, // "pu_..." (SEAM-16 0x004E)
    pub verification: Option<CardVerificationSummary>, // signature_status, provenance_status, mode, epoch (from card)
    pub card_operations: Vec<OperationId>, pub effective_generation: Option<u64>,
    pub loaded_digest: Option<ArtifactDigest>, pub error: Option<ErrorStatus>, pub updated_at: ConsoleTime,
    pub warnings: Vec<ChangeWarning>,           // as returned by the card's install/update/disable/remove route
}
```

`ServiceUpgrade` [PROPOSED] (code-first, as built on main: S1.10 #2284 for `native-dependency`, the OQ-D0-17 change for
`data-service`, OQ-D0-17 (B) slice 4 for `third-party-runtime`; DEV-0 plan OQ-D0-17, WP-D1-02 follow-up).
- **Which kinds.** It takes exactly the kinds the card serves on `S/service-upgrades` (SEAM-17 §3.12, §3.14.2):
  `native-dependency`, `data-service` and `third-party-runtime` (`KINDS`,
  `services/nv-stx-console/src/api/rollout/service_upgrade.rs:66`). Any other `artifact_kind` is refused at create
  with `MGT_FIELD_INVALID`, nothing recorded and nothing sent (INV-CON-31; `services/nv-stx-console/src/api/jobs.rs:441`).
  That includes `kms-service`, `management-service` and `profile`, which the card answers `unsupported_feature`.
  For a `third-party-runtime`, the card's own quorum gate refuses an unsafe roll at plan with `DEP_ROLL_QUORUM_UNSAFE`,
  and that is every plan on a 1 PD + 1 TiKV card (SEAM-19 §3.19). A refusal from the card leaves the target `Failed`
  with the card's code (`rollout/service_upgrade.rs:324`).
- **How it runs.** After staging (group `packages`), the console, as the binding's delegate under group
  `core_upgrade`, sends one plan `{artifact_kind, staged_artifact_digest}` and one bodiless start, each under its
  derived `Idempotency-Key` (§3.17). It then reads the card's record. The accepted start is never success.
- **When it is done.** Only the card's own terminal record makes the target `Active` (INV-CON-22):
  - `installed` for a `native-dependency`: installed, never activated;
  - `activated` for a `data-service`: the release is installed and the role's `RoleActivation` names it (SEAM-19
    INV-DEP-21);
  - `activated` for a `third-party-runtime`: the member is rolled, ready and resumed (SEAM-19 §3.19).
- **Active roles.** `data-service` and `third-party-runtime` jobs affect active roles. Their `group_size` is 1, and a
  larger value (2, say) is refused with `MGT_FIELD_INVALID` on `rollout.group_size`, not reduced, with nothing recorded
  (`jobs.rs:1261`). A `native-dependency` job affects none: it is installed, never activated. As built, only a core
  upgrade and a `data-service` or `third-party-runtime` service upgrade affect active roles (`affects_active_roles`,
  `jobs.rs:222`); the general rule below names the kinds as designed. Such a job records
  `offline_safety: not_applicable` while the console has no cluster association (§3.18.3).

`affects_active_roles` is true when `artifact_kind ∈ {core, data-service, kms-service, management-service, provider,
native-dependency, third-party-runtime}` (SEAM-19 OD-DEP-09 values) and the target reports any active role
[PROPOSED]; `management-service` covers a `nv-stx-verifier` colocated on a card (MVP §3 L274 allows colocation with
KMS). The console never upgrades itself through a job: `nv-stx-console` releases are installed on its own host by
that host's package manager [PROPOSED]. For such jobs `group_size` is fixed at 1:
appliance updates drain one node at a time, check spare capacity/quorum, install a signed release, validate health
and resume service [ARCH] (MVP §15 L1081); DIST's "bounded rolling groups with declared minimum availability"
(DIST §5 L138) is satisfied by groups of one until OD-CON-27 decides otherwise. A create request with a larger value
for such a job is rejected with `invalid_argument`, not silently reduced.

Plugin-change warning [ARCH]: updates, replacement, configuration edits, disabling and removal of bucket plugins,
compression, encryption and system providers return the same informational warning through the console and the
management API/CLI, with no extra confirmation step (MVP §20 L1454; MVP §18 L1337; MKT §17 L751; DIST §5 L140;
CPD §1 L57). [PROPOSED] The console copies the structured warning that the node route returns (SEAM-16 owns its
text) into the job's `warnings[]` at create (from a validate call) and into each `DeviceRollout` when the card returns
it; `POST S/deployment-jobs` never asks for an acknowledgement field.

External lifecycle owners [ARCH]: integrate with an existing DPF, network or fleet owner rather than competing with
its reconciliation; planned updates use drain, durability/quorum checks, physical fencing and post-update admission
(MVP §3 L212); nv-stx exposes readiness/drain to such a controller and never edits its generated objects; bare-package
installation and empty-host recovery stay independent of any controller (NVI §2 NVI-04 L43). [PROPOSED] (OD-CON-28)
A card whose capabilities report an external lifecycle owner for the core or a provider (SEAM-26) is excluded from
console jobs of the kinds that owner manages, with reason `ExternallyManaged`; the console may still stage artifacts
the owner requests through the ordinary node APIs.

Target resolution at create [PROPOSED]: union of `devices`, members of `groups`, and registered devices whose
observed admitted roles include a listed role; then filtered by console precheck compatibility (platform facts) and
by role eligibility for the artifact's execution class [ARCH] (DIST §5 L136); excluded devices are listed with a
reason, never silently dropped. Each action re-checks at execution: device still `Registered`, binding generations
unchanged, action group still delegated, the creating principal still holds `console:jobs.run`, mode/epoch equal
the frozen expectation [ARCH] revalidation (DIST §4 L113).

#### 3.18.2 Per-card rollout state machine (`schemas/records/con/rollout-states.v1.json`)

The union of the ADMIN and DIST state lists, with `verifying` kept as its own state and `waiting` qualified by a
reason [PROPOSED] (OD-CON-06):

```mermaid
stateDiagram-v2
  [*] --> Desired
  Desired --> Waiting: turn not reached / channel unavailable / transfer slots busy
  Waiting --> Downloading: reason cleared (pre-staging)
  Desired --> Downloading: slot free, prechecks pass
  Downloading --> Waiting: channel lost (resume later by digest/offset)
  Downloading --> Verifying: all ranges sent, complete accepted
  Verifying --> Staged: card verification record
  Verifying --> Failed: card rejected (DEP_* code)
  Staged --> [*]: action = Stage (terminal success)
  Staged --> Waiting: dependencies / group turn / offline safety / drain
  Waiting --> Installing: reason cleared (post-staging)
  Staged --> Installing: group turn reached, safety Safe
  Installing --> Active: card reports active (core: reconnect with expected loaded digest)
  Installing --> Waiting: channel lost during activation (outcome reconciled by operation ID)
  Installing --> Failed: explicit card failure (before or after switch, reported as such)
  Desired --> Cancelled
  Waiting --> Cancelled
  Downloading --> Cancelled: after the current chunk completes
  Verifying --> Cancelled: after verification completes (staged artifact kept inert)
  Staged --> Cancelled
  Failed --> Desired: job retry (attempt+1, after reconciliation)
  Active --> [*]
  Cancelled --> [*]
```

| `WaitReason` | Meaning |
|---|---|
| `RolloutTurn` | earlier groups not complete |
| `TransferSlots` | `max_parallel_transfers` or per-card transfer limit reached |
| `ChannelUnavailable` | device not connected; resumes on reconnect |
| `ChannelBusy` | per-device queue full |
| `Dependencies` | card reports `waiting-for-dependencies` (SEAM-19 §3.17) |
| `OfflineSafety` | SafetyReport `Unsafe` or `Unknown` (treated as unsafe, SEAM-11 §3.15) |
| `Drain` | card draining before activation |
| `OperatorPause` | job paused |

Rules [PROPOSED]: `Installing` → `Cancelled` is not an edge: once the card's installation or upgrade operation has
started, cancellation waits for its real completion and records the result [ARCH] no undo of irreversible effects
(DIST §5 L138). A job `retry` first reads the card's operation and installation state by the recorded operation
keys; it never re-sends an ambiguous mutation before reconciliation [ARCH] (PDE §5 L115).

#### 3.18.3 Groups and offline safety

For each group in order: (1) if `require_offline_safety`, the console requests a SafetyReport for the group's node set
from the cluster authority (SEAM-11 `S/membership` safety report) using a cluster-authority service credential
issued to the console (OD-CON-16); `Safe` proceeds, `Unsafe`/`Unknown` waits and rechecks every 60 s, and the job
pauses after 30 min; if no cluster association exists (empty hosts, single development card) the check is
`NotApplicable` and recorded as such; (2) activate the group; (3) wait for every member to report `Active` and its
roles ready within `group_health_gate_s`, where role readiness after a core or provider update includes the
post-update admission issued by `nv-stx-verifier`, which the console observes and never grants [ARCH] post-update
admission (MVP §3 L212; MVP §17 L1202); (4) next group. Staging may run ahead for all targets within transfer
limits [ARCH] deploy artifacts ahead of activation (MKT §16 L712); groups gate only activation [PROPOSED].

#### 3.18.4 Job state

```mermaid
stateDiagram-v2
  [*] --> Created
  Created --> Running: scheduler accepts
  Running --> Paused: pause action, pause_on_failure, safety timeout
  Paused --> Running: resume
  Running --> Completed: every target terminal success
  Running --> CompletedWithFailures: all terminal, ≥ 1 Failed or Cancelled
  Running --> Failed: failure_threshold exceeded (untouched targets → Cancelled)
  Running --> Cancelling: cancel
  Paused --> Cancelling: cancel
  Cancelling --> Cancelled: in-flight steps reached real completion
```

`Completed` is reported only when every target reached its action's terminal success; otherwise the aggregate is
`CompletedWithFailures` with counts [ARCH] aggregate completion cannot conceal partial failure (ADMIN §1.3 L66).
The console never reports cluster-wide feature availability; that remains the cluster authority's per-executor
readiness [ARCH] (DIST §5 L134; MVP §15 L1035).

[PROPOSED] (OD-CON-16) Relation to CP-023 cluster rollout (ADMIN §9.3 L305): both orchestrators use the node's
`S/upgrades`/installation routes, which refuse a second concurrent plan (`state_conflict`) and check expected
generations, so two orchestrators cannot both activate on one node; operators use one of them per cluster.

### 3.19 Core bootstrap and core upgrade delivery

[ARCH] Before a core channel exists, an authenticated operator-approved SSH/SFTP or supported provisioning step
installs the bootstrap core onto a prepared qualified OS; it does not flash firmware, format disks or enable
debugging (MVP §3 L242; DIST §2.2 L69; PDE §2 L27). The package is verified with the normal trust policy before it is
enabled (PDE §2 L27). Afterwards, core upgrades, plugin uploads, installs, configuration, activation and status use
the production management operations and the authenticated outbound channel (MVP §3 L242); core artifacts use the
node core-upgrade operation with `artifact_kind=core`, never plugin installation (ADMIN §1.1 L30; PDE §2 L27; DIST §2.2
L71). Console interruption during a core update is expected; the same operation and loaded digest are reconciled
after reconnect; upload or restart success is not proof of activation (DIST §2.2 L71; ADMIN §1.1 L38).

Further [ARCH] rules this seam relies on:

| Rule | Citation |
|---|---|
| The core installs by one supported package-manager/provisioning operation on an already qualified OS, then explicit enable/claim through the API/CLI; it supports offline verification/install and inventory/removal through normal host tooling | MVP §3 L183 |
| Core package installation does not flash a BFB or reconfigure the NIC | NVI §2 NVI-11 L85; MVP §3 L242 |
| A dormant preload has no process, listener or traffic and does not create the card identity; the unique identity key is created on first enabled start in local protected storage, never shipped as a shared factory credential | MVP §3 L185; MVP §15 L1017 |
| The built-in TLS/local-authentication/signature-verification substrate needed for registration and verification is present without optional runtime downloads | MVP §3 L187 |
| After local development enablement, unsigned core debug builds use the enrolled core-upgrade path, never SSH replacement | DIST §2.2 L69; PDE §3 L64; ADMIN §9.5 L330 |
| The core upgrade path works with zero providers and stays separate from CP-023 cluster rollout | ADMIN §1.1 L38 |

Bootstrap record [PROPOSED] (PDK role; production fleets use their provisioning system): `nv-stx-plugin core
bootstrap` records in the PDK console store `{target ssh host-key fingerprint, account, artifact_digest,
verification summary, trust anchors used, installed_at, actor, session}`; it never creates a binding, never stores
SSH credentials and is never treated as enrollment [ARCH] SSH activity recorded in the session, not a product
endpoint (PDE §4 L78).

[PROPOSED] (#1227, lane nv-stx4) Console store family 0xC00A `core_bootstrap` (§3.24): insert by (ds, seq), PDK role
only, JSON like 0xC005-0xC009. Its fields are the SSH host-key fingerprint (OpenSSH SHA256:), the account login name,
the installed core package (sha256:, one of the session's D/artifacts), the verification (verified with 1..=8
anchors, or not_required_development), the actor and the receipt time. It never holds a credential, and the batch
holds only the record. The routes are SEAM-17 §3.18.5's `core-bootstraps` rows.

Core upgrade through a job (`JobAction::CoreUpgrade`) [PROPOSED]:

```mermaid
sequenceDiagram
  participant C as nv-stx-console
  participant A as nv-stx-agent (old)
  participant N as nv-stx-agent (new)
  C->>A: uploads (artifact_kind=core) … complete → Staged
  C->>A: POST S/upgrades {artifact_kind: core, staged digest, expected core/config/mode generations} key=k3
  A-->>C: 201 {upgrade_id: OperationId op_…} (Planned)
  C->>A: POST S/upgrades/{id}/start key=k4
  A--)C: EVENT CoreRestartImminent (best effort)
  Note over A,C: channel drops; device rollout = Installing / Waiting(ChannelUnavailable)
  N->>C: reconnect, HELLO {process: new, loaded_core, pending_operations}
  C->>N: GET S/upgrades/{id}
  N-->>C: Completed (loaded digest = target) → Active   |   FailedAfterBoundary / ActivationUncertain → Failed or Waiting
```

If no reconnect arrives within `core_upgrade.reconnect_timeout_s` (default 600 s), the device stays `Waiting
(ChannelUnavailable)` with `ERR_OUTCOME_UNKNOWN` attached; it is never marked `Active` [ARCH] (DIST §2.2 L71). In the
PDK role the session reports the outage so authorized SSH/OS recovery can run (§3.20.4).

### 3.20 Development role: PDK console and sessions

[ARCH] The PDK uses the same enrollment, authenticated channel, artifact upload, installation, configuration and
activation framework as production; development extensions exist only for an enrolled card in locally enabled
development mode; there is no alternate installer, direct database control plane or permanent debugging service
(PDE §1 L15). `/dev/v1` is the development namespace on the PDK console API, not a card listener; API-driven card
actions become capability-checked frames on the ordinary enrolled channel; exact extension schemas are frozen in M0
(PDE §4 L78; DIST §2.1 L55; ADMIN §9.5 L338). Every development session, command, artifact acceptance, queued
operation and debug grant binds node identity, console binding, authenticated principal, mode epoch, target and
expiry; disabling advances the epoch and fences stale work (ADMIN §9.5 L336; DIST §2.1 L55). Each session is pinned
to exact registered card IDs, mode generation, disposable workspace, permitted operations and external test
endpoints (PDE §4 L76). Registration does not enable development mode; the PDK reports core installed, card
registered, development mode enabled, development channel authenticated and data stack ready as separate states
(PDE §2 L31).

#### 3.20.1 What this seam adds to SEAM-17's `/dev/v1` [PROPOSED]

| Concern | Rule |
|---|---|
| Session storage | `DevSession` records (SEAM-17 shape) live in the PDK console store with the cards' observed `development_epoch` pinned at start |
| Session admission | a card may join a session only if registered to this console, binding effective set includes `dev`, observed mode `Development` |
| Epoch fencing | on any HELLO or `ModeChanged` event whose epoch differs from a session pin, the session becomes `invalidated` (`CON_MODE_EPOCH_STALE`), its queued channel work is discarded and its debug grants are treated as revoked |
| Frame carriage | `dev.*` card operations travel as `ChannelOp::Named` with `dev` (`DevBinding`), group `dev` |
| Readiness projection | `/dev/v1` session detail reports the five PDE states from: bootstrap record (core installed), binding (registered), HELLO mode (development enabled), HELLO_ACK with `channel.dev` negotiated (development channel authenticated), card readiness (data stack ready) |
| Unsigned artifacts | `nv-stx-plugin pack` outputs are uploaded into the PDK cache with visibility `Development` and delivered through §3.17 unchanged; the card records `signature_status=not_required_development`, `provenance_status=unverified` [ARCH] (PDE §3 L62; DIST §2.1 L53); `pack` emits the digest-bound bundle and provenance while release signing/publication stays a separate production workflow, and development success never promotes a build's trust (MKT §11 L543; PDE §5 L107) |
| Mode control | none: the PDK console displays prerequisites and status only and has no operation that changes mode [ARCH] (PDE §3 L56; ADMIN §9.5 L332) |
| Run preconditions | before each `D/runs` or deployment step the PDK console checks the exact enrolled card ID, its current binding generation, `development_epoch` (PDE "mode generation") and loaded digest against the session pin, and reports harness/environment failure separately from product failure [ARCH] (PDE §6 L133) |
| Workspace reset | `/dev/v1` reset/reseed replaces only the session's disposable workspace; the card binding, credential and revocation floors and the console registry record are untouched [ARCH] (PDE §2 L37) |
| Target confinement | a session operates only on its pinned cards and test data; a dead channel is never a reason to select another card [ARCH] (DIST §2.1 L57; PDE §4 L76) |
| Session grant | the agent is granted the session once, including authenticated SSH inspection/restart recovery of the assigned card; ordinary iterations, diagnostic tools and routine core restarts need no further prompts [ARCH] (PDE §4 L76; PDE §3 L66; MVP §3 L252; ADMIN §9.5 L340). [PROPOSED] the grant is a `DevSession` field `granted_scope` fixed at `POST /dev/v1/sessions`; widening it creates a new session |

[PROPOSED] As built (#1303 T6b and #1313 T6c, WP-D1-01, lane nv-stx4; on main through combined B 6685fa674; nv-stx3's
rulings of 8 November 2026; `services/nv-stx-console/src/api/dev.rs`, `api/channel.rs`):
- **Start.** `POST /dev/v1/sessions/{ds}/start` (SEAM-17 §3.18.5) takes a `created` session to `active`.
  - The caller must own it. Another administrator's session, or an unknown one, is the concealed 404.
  - Then, per card in the session's order:
    1. the registry still delegates `dev` (`CON_ACTION_NOT_DELEGATED`);
    2. the card has a live `nvcc/1` session (`CON_CHANNEL_DISCONNECTED`);
    3. that session's HELLO_ACK enabled `channel.dev` (`CON_ACTION_NOT_DELEGATED`);
    4. its HELLO's mode is `Development` (`CON_MODE_EPOCH_STALE`).
  - The first failing card refuses the start, with nothing written.
  - The pins (each card's HELLO `development_epoch`), the state `active` and `con.dev_session.started` (SEAM-18
    0x000B000C, SEAM-17 audit code 23) are written in one durable batch before the 200.
  - A repeat on an `active` session answers it unchanged, with no re-pin and no record.
- **Epoch fence.** On every accepted HELLO, before the HELLO_ACK, two kinds of `active` session become `invalidated`:
  every session that pins the card at another epoch, and every session that pins it when the HELLO's mode is not
  `Development`.
  - Each gets one `con.dev_session.invalidated` (0x000B000D, system actor, audit code 24), all in one durable batch.
  - A fence that cannot be written ends the channel session (`SESSION_ERROR` `AUZ_DEPENDENCY_UNAVAILABLE`).
  - A lost channel alone invalidates nothing.
  - No `ModeChanged` EVENT exists yet, so a mode change is fenced at the card's next HELLO. Until then the card's §3.12
    check 8 refuses `dev.*` at a stale mode or epoch.

#### 3.20.2 Sequence: first development session on a card

```mermaid
sequenceDiagram
  participant P as nv-stx-plugin / pdk-mcp
  participant K as nv-stx-console (role=pdk)
  participant S as card OS (authenticated SSH)
  participant A as nv-stx-agent
  P->>S: core bootstrap (verified signed core-only package) — recorded, not a channel action
  S->>A: sudo nv-stxctl console register --url <pdk console> (or /nv-dev-core automation)
  A->>K: device authorization; approval with fingerprint + nonce match; redeem; channel HELLO (mode=production)
  S->>A: sudo nv-stxctl development enable (local only; epoch e+1)
  A--)K: EVENT ModeChanged {development, e+1}
  P->>K: POST /dev/v1/sessions {cards:[nd_…], workspace, permitted_operations}
  K->>K: pin epoch e+1; session active
  P->>K: D/deployments (unsigned build)
  K->>A: uploads + installation over the channel (card verifies under development policy)
```

The architecture lists the two local steps in both orders: "enable development locally and register the PDK"
(MVP §21 L1560) and "register with the PDK console … Locally enable development mode" (PDE §7 L145). [PROPOSED] The
contract supports both: registration never depends on the mode, the `dev` group is delegated at registration and
becomes effective only when the card reports `Development` (§3.5.3), and a session can start only after both steps
[ARCH] (PDE §3 L56).

#### 3.20.3 PDK console store contents

Target associations (registered devices), sessions, build and artifact records, diagnostic artifacts and bundles,
bootstrap records; never customer data and never an off-card storage or metadata service [ARCH] (PDE §4 L72).

#### 3.20.4 Core outage in a session

[ARCH] Pausing, crashing or restarting the core may drop the channel; the console reports disconnected/stale; no
resident debug relay, second listener or delegated relay credential is added; authorized SSH/OS recovery runs
within the session; after reconnect identity, binding, mode epoch and session authority are revalidated and the
operation journal is inspected before retrying (ADMIN §9.5 L340-L342; PDE §4 L74; DIST §2.1 L59). Plugin delivery
resumes through the channel, never through SSH (ADMIN §9.5 L342). [PROPOSED] The PDK console records SSH/OS actions
reported by the tooling as `OsActionRecord {session, card, action: inspect | restart, unit discovered, at}` and
reconciles them with the card's recovered host audit after reconnect (`dev.os_action.reconciled`, SEAM-18).

### 3.21 Restart and reconnect reconciliation

[ARCH] A disconnect preserves durable bounded progress, fences expired commands and permits idempotent
reconciliation after reconnect (ADMIN §1.3 L74). Reconnect resumes idempotently by digest and operation ID (DIST §4
L123). A restart does not establish whether a previously timed-out deployment committed; ambiguous operations are
not duplicated until reconciled (PDE §5 L115).

Console algorithm on each successful HELLO [PROPOSED]:

1. Compare HELLO generations with the registry; a lower generation or key epoch than the console's floor is
   `ID_FLOOR_ROLLBACK` (alert, session refused).
2. If `process` changed since the last session: mark every in-flight request of the old session `outcome_unknown`.
3. For each `DeviceRollout` not terminal: read the card state of its recorded step by operation key (operations,
   upload session, installation, upgrade). Re-issue a mutation only with the same `operation_key`, so the card's
   idempotency record returns the original result if the first attempt executed (SEAM-20 §3.15 "Console channel
   request" row).
4. Refresh observed documents if `capabilities_digest` or `inventory_revision` changed.
5. Recompute the next step from desired versus observed state; never replay a raw queued command.

Console restart [PROPOSED]: on start a replica loads registry and jobs from the store, acquires device leases only
when cards connect, and runs steps 2-5 per device. Rollout records written before the crash are durable (store
commit precedes any request send).

Card restart: the card keeps bindings, consumed claims, credential, mode and operation journal [ARCH] (DIST §2.1 L59;
ADMIN §1.1 L38; PDE §5 L119) and reports pending operations in HELLO key 21.

### 3.22 Console API route catalogue (console authority)

All routes are on `console.api`, `authority_scope=console` (value per SEAM-17 OD-MGT-12), JSON, generated into
`schemas/openapi/nv-stx-console.v1.openapi.json`; tokens carry the `ConsoleMgmt(ConsoleId)` audience (SEAM-14);
mutations require `Idempotency-Key`; updates require `If-Match` [ARCH] conventions (ADMIN §3 L100); route list
[ARCH] where cited, otherwise [PROPOSED].

| Route | Verbs | Caller / required `ActionId` (`console` plane; names [PROPOSED]) | Tag |
|---|---|---|---|
| `/v1/auth/sessions`, `/v1/me` | as AUZ | console administrators | [ARCH] (ADMIN §1.3 L58) |
| `/v1/openapi.json`, `/v1/capabilities`, `/v1/health`, `/v1/readiness` | GET | any session | [PROPOSED] |
| `S/device-authorizations` | POST (card, pre-auth); GET list (filters `user_code`, `state`) | card; `console:devices.read` | [ARCH] (ADMIN §1.3 L63) |
| `S/device-authorizations/{dz}` | GET; `/approve`, `/deny` | `console:devices.approve` | [ARCH] (ADMIN §1.3 L63) |
| `S/device-authorizations/{dz}/redeem`, `/cancel` | POST | card with `device_code` + PoP | [PROPOSED] (OD-CON-04) |
| `S/enrollment-grants` | POST, GET; `/{eg}/revoke` | `console:devices.approve` | [PROPOSED] (DIST §3 L90) |
| `S/registered-devices` | GET (filters state, liveness, group, label, role, mode) | `console:devices.read` | [ARCH] (ADMIN §1.3 L64) |
| `S/registered-devices/{device_id}` | GET; PATCH (labels, groups, `delegated_actions`: narrowing applies at once, widening only up to the card's local ceiling and only after the card accepts `con.delegation.update`); DELETE (remove) | `console:devices.admin` | [ARCH] item, removal (ADMIN §1.3 L64); PATCH [PROPOSED] |
| `…/{device_id}/status` | GET | `console:devices.read` | [ARCH] (ADMIN §1.3 L64) |
| `…/{device_id}/desired-state` | GET, PUT (`If-Match`) | `console:devices.admin` | [ARCH] (ADMIN §1.3 L64) |
| `…/{device_id}/credentials/revoke` | POST | `console:devices.admin` | [ARCH] (ADMIN §1.3 L64) |
| `…/{device_id}/transfer` | POST | `console:devices.admin` | [PROPOSED] (§3.7.2) |
| `…/{device_id}/channel` | POST (h2 duplex) | card, mTLS | [ARCH] (ADMIN §1.3 L65) |
| `S/device-groups` | CRUD: POST `{name}`; GET list (live groups by name); GET, PATCH `{name}` (rename), DELETE `/{gp}`; rename and delete take `If-Match: "r<revision>"` (428 missing, 412 stale) (#1416) | create, rename and delete `console:devices.admin`; list and get `console:devices.read` | [PROPOSED] (DIST §4 L113 "groups") |
| `S/package-sources` | CRUD | `console:sources.admin` | [PROPOSED] (OD-CON-09) |
| `/v1/plugin-catalog` and release detail/config-schema | GET | `console:packages.read` | [ARCH] reuse (ADMIN §5.2 L198; PCFG §3 L68) |
| `S/plugin-packages` | POST (import by reference); GET | `console:packages.import` | [ARCH] (ADMIN §5.2 L198) |
| `S/plugin-packages/uploads` (+ `/{id}`, `/chunks/{offset}`, `/complete`) | as SEAM-17 | `console:packages.import` | [ARCH] same contract (ADMIN §5.2 L200) |
| `S/package-cache` | GET; DELETE `/{digest}` (unpinned only) | `console:packages.admin` | [PROPOSED] |
| `S/trust` | GET, PUT (`If-Match`) | `console:trust.admin` (separately authorized and audited) | [ARCH] trust changes use their own route (DIST §4 L121) |
| `S/deployment-jobs` | GET, POST | `console:jobs.run` | [ARCH] (ADMIN §1.3 L66) |
| `S/deployment-jobs/{dj}` | GET; `/cancel`, `/retry` | `console:jobs.run` | [ARCH] (ADMIN §1.3 L66) |
| `S/deployment-jobs/{dj}/devices` | GET (paginated per-device states) | `console:jobs.read` | [PROPOSED] |
| `S/deployment-jobs/{dj}/pause`, `/resume` | POST | `console:jobs.run` | [PROPOSED] |
| `/v1/operations`, `/v1/operations/{op}` | GET | caller's own and permitted | [ARCH] operation status (ADMIN §5.2 L198) |
| `S/audit` | GET (C1 stream; filters `kind`, `node_id`, `dj`, `principal`, `from`/`to` time, cursor; `page_size` 1..=500, default 100, larger values rejected per the SEAM-18 §3.10 query contract) | `console:audit.read` | [PROPOSED] |
| `/dev/v1/...` | SEAM-17 §3.18.5 | `dev.session` principals | [ARCH] (PDE §4 L78); role `pdk` only [PROPOSED] |

The required permissions are SEAM-14 `ActionId`s in the `console` plane (grammar `<plane>:<Name>`, SEAM-14 §3.9),
registered in SEAM-14's `actions.v1.json`; list/get and actions on registered devices require explicit
device-management grants [ARCH] (ADMIN §1.3 L64); the action names are [PROPOSED]. Administrators hold them through
roles: SEAM-14 §3.9 is asked to add console role presets that bundle them [PROPOSED]: `console.admin` (every
`console:*` action), `console.operator` (`console:devices.read`, `console:devices.approve`, `console:packages.read`,
`console:packages.import`, `console:jobs.read`, `console:jobs.run`) and `console.read-only` (`console:*.read`);
`console:trust.admin` is never in an operator preset because trust changes are separately authorized (DIST §4 L121).

Node and console endpoints advertise distinct authority scopes; equal route prefixes do not make their records or
grants interchangeable [ARCH] (ADMIN §1.3 L68; DIST §6 L147). [PROPOSED] (OD-CON-05, with OD-AUZ-18 and OD-MGT-12):
the console serves only console routes on its own listener and base URL; a node token presented to the console, or
a console token to a card, is rejected by audience before any handler runs.

### 3.23 CLI surfaces

[ARCH] `nv-stxctl` and the console use the same published operations (ADMIN §1.3 L58); every supported console/CLI
operation maps to a public documented API action (ADMIN §8 L254); a drift check rejects undocumented console/CLI
calls (ADMIN §10 L374). Verbs below are [PROPOSED]; card-side verbs are shared with SEAM-17 §3.17.3.

| Command | Runs on | Calls |
|---|---|---|
| `sudo nv-stxctl console register --url U [--ca-file F] [--expect-console-spki H] [--allow G,…] [--authorization-fd N] [--no-channel]` | card (root, local socket) | node `POST S/console-bindings` + `Idempotency-Key` (SEAM-17 §3.17.2): `--url` → `console_url`; `--ca-file` / `--expect-console-spki` → `expected_trust` (`console-pin`, §3.5.1); `--allow` → `requested_groups`; `--no-channel` → `channel_enabled: false` (default `true`); ceremony §3.4 |
| `sudo nv-stxctl console status` | card | node `S/console-bindings/{id}/status` |
| `sudo nv-stxctl console renew` | card | re-authorization claim (§3.6.3) |
| `sudo nv-stxctl console revoke` / `unregister` | card | `…/credentials/revoke` / `DELETE` |
| `sudo nv-stxctl console transfer --url U …` | card | claim `transfer` (§3.7.1) |
| `sudo nv-stxctl console allow G,…` / `deny G,…` | card | binding ceiling (§3.5.3) |
| `sudo nv-stxctl console channel enable|disable` | card | binding channel flag |
| `nv-stxctl --authority console --endpoint U login` (global flags per SEAM-17 §3.24.1; `--url` belongs to the `console register`/`transfer` subcommands only) | workstation | console `/v1/auth/sessions` |
| `nv-stxctl console devices list|show|revoke|remove|desired-state` | workstation | `S/registered-devices…` |
| `nv-stxctl console authorizations approve <user_code> --fingerprint nvfp1:… [--nonce-sha256 H]` / `deny` | workstation | `S/device-authorizations…` |
| `nv-stxctl console sources …`, `packages import|upload|import-dir|cache` | workstation | `S/package-sources`, `S/plugin-packages…` |
| `nv-stxctl console deploy <digest> --targets … [--action …]`, `jobs list|show|devices|cancel|retry|pause|resume` | workstation | `S/deployment-jobs…` |
| `nv-stx-plugin core bootstrap|update`, `dev`, `deploy` | workstation | SSH bootstrap (§3.19); PDK console `/dev/v1` and console routes |
| `tools/pdk-mcp` tools | workstation | the same `/dev/v1` and console operations [ARCH] (ADMIN §9.5 L338) |

Secrets (unattended grants, registry credentials) are read from a file descriptor or a write-only reference, never
command-line arguments [ARCH] (DIST §3 L90; MVP §10 L678). Automation reports `NOT_AVAILABLE` when a planned
interface is missing instead of inventing requests or success [ARCH] (DIST §3 L94); the CLI verbs return
`ERR_NOT_AVAILABLE` in the same case [PROPOSED].

### 3.24 Console store

[ARCH] The console registry stores management associations and rollout records, not a duplicate customer-object
database or an independent tenant authorization ledger; installed cluster/provider authorities remain
authoritative for tenant installation and bucket bindings (DIST §6 L151). The console never polls the storage
database (MVP §15 L1029).

```rust
// services/nv-stx-console/src/store/mod.rs (sketch)
pub trait ConsoleStore: Send + Sync {
    fn read(&self) -> StoreSnapshot<'_>;                               // consistent view at a sequence
    /// Durable before return; audit records of the batch are part of the same commit (SEAM-18 path C1).
    fn commit(&self, batch: StoreBatch, guard: CommitGuard) -> Result<StoreSeq, StoreError>;
    fn acquire_device_lease(&self, node: NodeId, replica: ReplicaId) -> Result<DeviceSessionLease, StoreError>;
}
pub enum CommitGuard { None, DeviceLease(DeviceSessionLease), Revision { key: StoreKey, expected: u64 } }
```

| Record family | Key | Content |
|---|---|---|
| `console.identity` | singleton | `ConsoleId`, identity, role, key references (never private keys in clear; OD-CON-13) |
| `device_authorization` | `dz` | §3.4 (device code stored as SHA-256 only) |
| `enrollment_grant` | `eg` | SEAM-13 content, consumption state |
| `budget_counter` | (kind, key, window) | §3.4.6 counters shared by replicas |
| `registered_device` | `node_id` | §3.15.1 (including tombstones and floors) |
| `device_lease` | `node_id` | §3.14.5 |
| `device_group` | `gp` | Family `0xC011`, JSON, upserted by `gp`, with a tombstone on delete (#1416). The record is `{id (gp), name, revision, created_unix_ms, deleted}`, and the view renders `created_at`. `members` is derived at read time from the registered devices' `groups` (§3.15.1) and is never stored. A name is `^[a-z0-9][a-z0-9._-]{0,62}$` and unique among live groups (409 `CON_LOGIN_TAKEN`), with at most 256 live groups (`ERR_LIMIT_EXCEEDED`). Each write is one batch with its `con.device_group.changed` audit record |
| `package_source` | `po` | §3.16.1 (credential as reference only) |
| `cache_entry` | artifact digest | §3.16.4 (bytes in the cache directory, not the store) |
| `trust_policy` | singleton | console precheck policy (SEAM-19 shape) |
| `deployment_job`, `device_rollout` | `dj`, (`dj`, `node_id`) | §3.18 |
| `operation` | `op` | console-side operations |
| `dev_session`, `bootstrap_record`, `os_action` | `ds`, … | PDK role only; (#1227) `bootstrap_record` is family 0xC00A `core_bootstrap`, keyed (ds, seq) (§3.19 "Bootstrap record") |
| `audit` | C1 sequence | `con.*` kinds (SEAM-18) |

Never stored [ARCH] unless noted: customer objects, object names or content, tenant/namespace authorization state
(DIST §6 L151; MKT §3 L120), data keys (CONF §15.1 L619; ADMIN §1.3 L68), KMS recovery material (MVP §10 L678), card
private keys (MVP §15 L1017; DIST §3 L85), node-local passwords (MVP §15 L1023; ADMIN §1.3 L58), device polling codes
in clear [PROPOSED] (DIST §3 L86 forbids display/logging), registry credential values (references only)
(ADMIN §5.2 L198).

Restore of a console store backup [PROPOSED]: the restored console re-reads the current trust policy before resuming
jobs, so a restored snapshot cannot revive a revoked release [PROPOSED] (the architecture states this for confidential
deployments, MKT §13 L667; the baseline rule is rollback/freeze protection within the maximum age [ARCH],
MKT §13 L667); restored device records keep
their floors; a HELLO whose credential or binding generation is above the restored record is refused with
`CON_BINDING_STALE` until the card re-authorizes locally (§3.6.3), because revocations issued after the backup are
not in the restored store (`ID_FLOOR_ROLLBACK` stays reserved for generations below the floor). Cards never lower
their own floors because of a console restore [ARCH] (MVP §15 L1025; ADMIN §1.1 L36).

Backend [PROPOSED] (OD-CON-01): M1 uses one active replica with an append-only local journal reusing the SEAM-19
frame (`NVJ1`, deterministic CBOR payloads, record types in a console-owned `0xC0xx` range) plus snapshots, with an
operator backup/restore procedure; replicated HA (one logical identity, several replicas) is qualified in M3. The
backend is never the storage TiKV/PD deployment.

[PROPOSED] (#1229, WP-D1-01 task 4, lane nv-stx4) Console store family `0xC00B` `enrollment_grant`
(`services/nv-stx-console/src/store.rs`): JSON, upserted by `eg`. It holds the grant's metadata (allowed
fingerprints, delegated actions by name, issuer, `issued_unix_ms`, `not_after_unix_ms`), its state (`active`,
`consumed` or `revoked`), `consumed_by` (`dz`), `revoked_by` and the SHA-256 of the signed COSE bytes, by which a
create's grant is found (§3.4.5). The signed bytes are never stored. Expiry is read from `not_after` and never
written as a state.

[PROPOSED] (#1254, WP-D1-01 C1a, lane nv-stx4; on main through #1316 at 6685fa674; nv-stx3's rulings of
8 November 2026) Console store family `0xC00C` `audit` (append; `services/nv-stx-console/src/store.rs`) is the
console's C1 audit stream (SEAM-18 §3.7). Each record is written in the same batch as the change it records, before
the answer.
- **Payload v2** is `index u64 (BE) ‖ prev [32] ‖ event`: one canonical SEAM-18 `AuditEvent` on stream C1, whose
  source is the console's `console_id` with service `console`, scope System and an empty partition. The index is
  assigned at write (from 1, the highest stored + 1, never reused), and `prev` is the SHA-256 of the previous
  payload. The chain is unsigned until anchored (SEAM-18 OD-TEL-22 (a) interim).
- **Refusals.** A batch carrying a record out of chain is refused before anything is written. The open refuses a
  broken chain, a v2 frame of another family and a v2 payload that is not a C1 event.
- **Payload v1**, the interim JSON of WP-D1-01 task 4 (a development bed only), is read explicitly as legacy and is
  never a C1 event. A batch that carries one through `transact` is refused. (#1710, folding #1709) `change_admin`
  (console-administrator create and role change) now writes `con.admin.role_changed` 0x000B000E as a C1 record in
  the administrator record's batch (`store.rs` `change_admin`, `api/admins.rs`), so administrator privilege changes
  are chained. The only v1 writers left on main are the interim `Rec::InterimAudit` frames, written only for a `con.*`
  kind SEAM-18 has not registered on C1: the trust-policy `PUT` (`con.trust.changed`), the cache eviction
  (`con.package.evicted`) and the import (`con.package.imported`) (SEAM-18 §3.6). Each moves onto C1 when its kind is
  registered.

### 3.25 Audit and telemetry obligations

[ARCH] Instance enrollment/removal goes to privileged infrastructure audit (MVP §16 L1091); trust-policy changes
are separately authorized and audited (DIST §4 L121); every administrative mutation is audited (ADMIN §3 L106).
Envelope, streams and requirement classes are SEAM-18's; kinds in domain `0x000Bxxxx` (`con`); the kind list and
details below are [PROPOSED]:

| Kind | When | Details (no secrets, no device code, no credential bytes) |
|---|---|---|
| `con.enrollment.requested` | create accepted | `dz`, `node_id`, fingerprint, source address, requested actions |
| `con.enrollment.key_conflict` | a create for a `node_id` that already has a pending request with a different key (§3.4.6) | `node_id`, both fingerprints, source addresses |
| `con.enrollment.lookup_throttled` | failed `user_code` lookup budget exhausted (§3.4.6) | principal, count |
| `con.enrollment.superseded` | (0.6) the console supersedes its own unredeemed reservation for a node under the same `MK` and cancels the old device authorization (§3.4.2 condition (d); OD-CON-29) | `node_id`, fingerprint, old and new `dz`, the superseded and the accepted `binding_generation` |
| `con.enrollment.approved` / `rejected` / `expired` | ceremony transitions | `dz`, approver principal, delegated actions, reason |
| `con.card.registered` | redeem success | `node_id`, binding and credential generations, console role |
| `con.binding.renewed` / `revoked` / `transferred` / `removed` | credential and binding changes | generations, initiator side; (0.5) for a revocation or removal that cancels a transfer (§3.5.2 "Leaving `Transferring`"), the cancelled claim's ID and, for a §3.7.2 offer, its `ta_id`. (0.6) [PROPOSED] A no-op revoke or unregister (the binding is already in the target state, SEAM-13 0.32 §3.3 item 8) uses the route's own kind (`revoked` or `removed`) with the detail `unchanged = true` and the binding's current state and generations. It is one J1 `AuditOnly` event at `normal`, `warn` and `mutation-floor`, and none at `recovery-floor` (nv-stx3's SEAM-18 ruling, recorded in SEAM-13 0.32 §13 item 5). A failed write of it changes neither the route's answer nor its code |
| `con.channel.session` | every session open/close, never sampled (A1 audit, path C1; only debug logs may be sampled [ARCH] (MVP §16 L1195; SEAM-18 INV-TEL-03); the card's reconnect backoff, §3.14.4, bounds the rate) | `cn`, replica, close reason |
| `con.channel.rejected` | §3.12 rejections of classes 2-4; (0.5) a `con.binding.released` the console cannot read (reason outside 1-3 or no body, §3.6.2) | code, `node_id`, `request_id` |
| `con.artifact.imported` / `verified` / `rejected` | import pipeline | digest, kind, source, precheck statuses |
| `con.rollout.state_changed` | each `DeviceRollout` transition | `dj`, `node_id`, from/to, wait reason, error code |
| `con.job.created` / `cancelled` / `completed` | job lifecycle | counts |
| `con.trust.changed`, `con.source.changed` | console trust and source changes | revision |

Card-side records of the same events (binding journal, `con.*` node mirror) use the J1 path (SEAM-18). Spans
`con.channel.request` (agent, console) and `agent.enroll` are SEAM-18's names; channel requests carry
`TraceContext` with `parent_untrusted = 1` (SEAM-18 §3.13).

[PROPOSED] (#1103, lane nv-stx3) **§3.25, card-side audit kind (R3).** `con.binding.requested`, code 0x000B0001, A1, J1, written in the register
batch. Its details are listed under SEAM-18 below. It never carries the URL path, query or port, the trust digests
or a secret.

[PROPOSED] (#1156, lane nv-stx3) **SEAM-23 INV-CON-48:** the card records the actual algorithms in `con.binding.activated` (not in 0x8021, which has no key for them; key 24 is a later row).

[PROPOSED] (#1710, which folds #1709, #1721, #1727 and #1734, lanes nv-stx4 and nv-stx3; nv-stx3's rulings as
SEAM-23 owner, 9-10 November 2026) **The console's C1 records as built.** The kinds, details and codes are SEAM-18
§3.6's "Console C1 kinds as built" and SEAM-17 §3.2's; this lists what writes them
(`services/nv-stx-console/src/api/enroll.rs`, `api/jobs.rs`, `api/dev.rs`, `store.rs`):
- **Enrollment.** The device-authorization create (only one the pre-authentication budget admitted, INV-CON-35; a
  budget refusal stays a metric), approve, deny and redeem write `con.enrollment.requested`, `approved`, `denied` and
  `redeemed`. The actor is anonymous on create and redeem; the target is the card. A repeat redeem with a valid proof
  re-delivers the stored credential (INV-CON-06) and writes `redeemed` with `delivery` 2.
- **Enrollment refusals that write state.** An approve whose `expected_fingerprint` does not match is counted and
  writes `con.enrollment.mismatch`. The transition to Expired (TTL passed, third mismatch, third `slow_down`) writes
  `con.enrollment.expired` from the route that observes it, in the same batch as the state; a later look at an
  authorization already Expired writes nothing. Polls answered `pending` or `slow_down` write no record and are counted
  by `nvstx_console_enrollment_polls_total{answer}` (SEAM-18 §3.12).
- **Registry and jobs.** The registered-device `PATCH` writes `con.device.updated` (changed fields 1 labels, 2 groups,
  3 delegated_actions). A recorded deployment job writes `con.job.created` (job kind 1 stage, 2 core_upgrade).
- **Development sessions.** The create writes `con.dev_session.created`. Stop, OS actions, builds, build cancels,
  artifacts, bundles and core bootstraps write `con.dev_session.operation`. Run submits and cancels write the same kind
  (ops 8 and 9, audit codes 71 and 72). Workspace resets and reseeds (`POST /dev/v1/sessions/{ds}/reset` and
  `…/reseed`, WP-D1-04 task 5) write it too, as ops 10 `workspace_reset` and 11 `workspace_reseed` with audit codes 89
  and 90 (SEAM-17 §3.2). Each raises the session's workspace generation by one and changes nothing else. The card side
  stays `pending` until `dev.workspace.reset|reseed` is carried (console `api/dev.rs` module notes;
  `schemas/telemetry/audit-event.v1.proto` `ConDevSessionOperation`).
- **Recovery.** The store's open after a reboot under an earlier boot's `POISONED` marker writes `con.store.recovered`
  first, in its own batch, before the marker is removed.
- **Common rules.** Every record is in the batch of the state it records, before the answer. None carries a user code,
  `device_code`, secret, payload or path. Trust-policy changes, cache evictions and imports still write their interim
  string kinds through the `0xC00C` family (SEAM-18 §3.6).

### 3.26 Tunables and proposed defaults

All values [PROPOSED]; owners of shared values in brackets. Shared keys keep their owner's exact name; this seam's
keys follow SEAM-19 §3.10 (`snake_case` dotted paths, quantities carry their unit in the name) [PROPOSED].

| Tunable | Default | Range |
|---|---|---|
| `enrollment_request_ttl` [SEAM-13 §3.25; name and value owned there] | 15 min | 5-60 min |
| `enrollment.poll_interval_s` | 5 s | 1-30 s |
| `enrollment.user_code_char_count` | 8 | 8-10 |
| `mgmt_credential_ttl` [SEAM-13 §3.25; name and value owned there] | 7 d | 1-30 d |
| `credential.overlap_s` | 1 h | 5 min - 24 h |
| `channel.heartbeat_s` | 30 s | 10-120 s |
| `channel.dead_after_count` (missed heartbeats) | 3 | 2-6 |
| `channel.backoff_cap_s` (initial 1 s, ×2, full jitter) | 300 s | 60-900 s |
| `channel.request_ttl_s` | 60 s | 1-900 s |
| `channel.max_frame_body_bytes` | 256 KiB | 16 KiB - 1 MiB |
| `channel.stream_window_bytes` / `channel.session_window_bytes` | 1 MiB / 8 MiB | |
| `device.unreachable_after_s` | 1 h | 5 min - 7 d |
| `cache.capacity_bytes` | 20 GiB | ≥ largest pinned set |
| `source.max_artifact_bytes` | 2 GiB | ≤ card staging budget |
| `job.max_target_count` | 1 024 | |
| `job.max_parallel_transfer_count` | 4 | 1-64 |
| `job.group_health_gate_s` | 300 s | 30-3 600 s |
| `job.safety_recheck_s` / `job.safety_wait_max_s` | 60 s / 30 min | |
| `core_upgrade.reconnect_timeout_s` | 600 s | 60-3 600 s |
| `job.step_deadline_s` (one rollout step: reserve, transfer, complete, install or upgrade call, including retries) | 30 min | 1 min - 24 h |
| `job.step_backoff_cap_s` (initial 1 s, ×2, full jitter) | 60 s | 10-600 s |
| `trust.max_age_s` [SEAM-19 `freshness_max_age_s`] | 7 d (M0 value) | 1 h - 90 d |
| `registry.max_device_count` | 4 096 | |

## 4 Invariants

| ID | Invariant | Tag | Test |
|---|---|---|---|
| INV-CON-01 | Console registration is a management trust binding only: it never grants cluster membership, production attestation or admission, service roles, customer credentials, tenant grants, bucket activation or data keys | [ARCH] (MVP §15 L1023; ADMIN §1.3 L58, L68; DIST §3 L88; COV §2 L35; COV §3 L79; PDE §2 L31; CONF §15.1 L619; CONF §12 L421) | CT-CON-01 |
| INV-CON-02 | The card's management private key is generated on the card and never leaves it; no console message, record or log contains it | [ARCH] (MVP §15 L1017; ADMIN §1.3 L68, L70; DIST §3 L85) | CT-CON-02 |
| INV-CON-03 | A credential is issued only against proof of possession of the card key, for the exact console and one fresh single-use authorization; expiry, replay, wrong-console approval and identity substitution are rejected | [ARCH] (ADMIN §1.3 L68; MVP §15 L1023) | CT-CON-03 |
| INV-CON-04 | Knowing the user code alone cannot claim a node: redeem needs the device code and an `MK` signature, and approval needs the matching fingerprint | [ARCH] code alone insufficient (ADMIN §1.3 L63); fingerprint confirmation [PROPOSED] | CT-CON-04 |
| INV-CON-05 | The device code is never displayed, logged or returned to administrators; node-local passwords and recovery secrets never reach the console | [ARCH] (DIST §3 L86, L90; MVP §15 L1023; MVP §10 L678) | CT-CON-05 |
| INV-CON-06 | Consumption is atomic; retries reconcile by request identity and never create a second registration, a second credential for the same redeem, or reset claims or revocation floors | [ARCH] (DIST §3 L87; MVP §15 L1023) | CT-CON-06 |
| INV-CON-07 | The card reports registration success only after the binding, consumed claim and credential generation are durable in its journal | [ARCH] (DIST §3 L87) | CT-CON-07 |
| INV-CON-08 | A card has at most one active console binding; HA replicas share one console identity; a PDK and a production console never both own a card | [ARCH] (ADMIN §1.3 L68; DIST §2.2 L71, §3 L96; MVP §3 L242) | CT-CON-08 |
| INV-CON-09 | Rebinding happens only through a current-owner transfer or local authority, never through a claim reset or reused code | [ARCH] (ADMIN §1.3 L68; DIST §3 L96; MVP §15 L1025) | CT-CON-09 |
| INV-CON-10 | Console loss, binding removal, credential revocation or provider removal never resets a card to unclaimed or lowers its floors | [ARCH] (MVP §15 L1025; ADMIN §1.1 L36, §1.3 L68; MVP §20 L1420) | CT-CON-10 |
| INV-CON-11 | Unregister removes only the management relationship: no customer data erasure, cluster departure or provider removal; local management stays usable | [ARCH] (DIST §3 L96; ADMIN §8 L259) | CT-CON-11 |
| INV-CON-12 | An unenrolled or channel-disabled host opens no outbound console connection; enrolled channel cost is counted in the enrolled footprint | [ARCH] (ADMIN §1.3 L74, §1.2 L54; MVP §3 L189, L200) | CT-CON-12 |
| INV-CON-13 | The channel is initiated by the card, mutually authenticated with TLS 1.3 without 0-RTT, and needs no inbound deployment port | [ARCH] (DIST §4 L115; ADMIN §1.3 L65; MVP §12 L868) | CT-CON-13 |
| INV-CON-14 | The channel carries only channel-delegable node-authority operations (and `dev.*` in development mode) and the fixed `con.*` card operations; never shell commands, local-only, recovery or cluster-authority operations | [ARCH] (ADMIN §1.3 L65; DIST §4 L115; PDE §4 L74) | CT-CON-14 |
| INV-CON-15 | Every channel request binds target node, operation identity, authorization generation, expected revision and expiry; the card rejects cross-card replay, stale generations, revoked credentials and replayed sequence/request IDs before dispatch | [ARCH] (DIST §4 L115; ADMIN §1.3 L65) | CT-CON-15 |
| INV-CON-16 | Revocation fences queued commands and refresh; the card rejects stale binding or credential generations without the console online | [ARCH] (ADMIN §1.3 L68, L74) | CT-CON-16 |
| INV-CON-17 | A disconnect preserves durable bounded progress and never grants indefinite offline management authority; reconciliation after reconnect is idempotent | [ARCH] (ADMIN §1.3 L74; DIST §4 L123) | CT-CON-17 |
| INV-CON-18 | No S3 request, admitted workload or KMS operation depends on the console or a marketplace; console loss pauses only new distribution | [ARCH] (DIST §4 L123; MVP §3 L80; MKT §13 L628) | CT-CON-18 |
| INV-CON-19 | Cards need console connectivity only: no marketplace access, registry credentials, Cargo, compiler or build scripts | [ARCH] (MVP §15 L1033, L1035; ADMIN §1.3 L72; DIST §4 L117) | CT-CON-19 |
| INV-CON-20 | Each card verifies every artifact independently under its own mode-bound policy; a console precheck, login or transport identity never substitutes for card verification or mints trust | [ARCH] (MVP §15 L1033; ADMIN §1.3 L72; DIST §4 L121; COV §5 L148) | CT-CON-20 |
| INV-CON-21 | Transfers resume by digest and offset with identical bytes; a partial or unverified package is never executed | [ARCH] (MVP §15 L1033; ADMIN §5.2 L202; DIST §4 L117, L123) | CT-CON-21 |
| INV-CON-22 | Transfer success, upload completion, restart or a lost connection is never reported as installation, activation or qualification | [ARCH] (DIST §4 L117, §2.1 L53, §2.2 L71; ADMIN §1.1 L38; PDE §4 L91) | CT-CON-22 |
| INV-CON-23 | Registration, staging, system installation, tenant installation and bucket activation remain separate; distribution never activates a bucket or widens authority | [ARCH] (MVP §15 L1035, §23 L1744; DIST §5 L129-L133; FPC intro L9) | CT-CON-23 |
| INV-CON-24 | A deployment job freezes one artifact digest, its targets, action/configuration and desired generation; targets and permissions are revalidated at every action | [ARCH] (ADMIN §1.3 L66; DIST §4 L113) | CT-CON-24 |
| INV-CON-25 | Per-card outcomes are always reported; aggregate completion never conceals partial failure; the console never advertises cluster-wide availability from one node | [ARCH] (ADMIN §1.3 L66; DIST §5 L134; MVP §15 L1035) | CT-CON-25 |
| INV-CON-26 | Rack tags and labels guide scheduling only and never authorize device access | [ARCH] (DIST §4 L113) | CT-CON-26 |
| INV-CON-27 | Changes affecting active roles activate in bounded groups only after an offline-safety `Safe` verdict; `Unknown` is unsafe | [ARCH] (DIST §5 L138; MVP §15 L1081); verdict handling [PROPOSED] (SEAM-11 §3.15) | CT-CON-27 |
| INV-CON-28 | No automatic rollback, historical compatibility scan or migration; a failed transfer leaves the active installation unchanged; post-activation failure is explicit status | [ARCH] (DIST §5 L140; MVP §15 L1035; MKT §17 L772; CPD §6 L255; COV §9 L231 for the confidential profile) | CT-CON-28 |
| INV-CON-29 | No console route, channel operation, `/dev/v1` call, desired-state item or package can enable or disable development mode | [ARCH] (ADMIN §9.5 L332; PDE §3 L56; DIST §2.1 L51; PCFG §3 L58) | CT-CON-29 |
| INV-CON-30 | Unsigned artifacts are accepted only by a card in locally enabled development mode under its current epoch; a mode change invalidates stale queued work, sessions and acceptances; an unsigned acceptance never carries into production | [ARCH] (ADMIN §1.3 L72, §5.2 L200; DIST §2.1 L55, §4 L123) | CT-CON-30 |
| INV-CON-31 | Core artifacts go through node `S/upgrades` with `artifact_kind=core`, never plugin installation; completion requires reconnect with the expected loaded digest | [ARCH] (ADMIN §1.1 L30, L38; DIST §2.2 L71; PDE §2 L27) | CT-CON-31 |
| INV-CON-32 | The console stores management associations and rollout records only; it never stores customer objects, tenant authorization state or TiKV data, and never reads the storage database | [ARCH] (DIST §6 L151; MVP §15 L1029) | CT-CON-32 |
| INV-CON-33 | Registry credentials are held by the console backend only; cards never inherit console fetch authority; import accepts only digest references from configured sources within redirect and transfer budgets | [ARCH] (DIST §4 L113; ADMIN §5.2 L198; DIST §4 L119) | CT-CON-33 |
| INV-CON-34 | An unreachable card stays stale/unreachable and is never implicitly removed | [ARCH] (ADMIN §1.3 L64) | CT-CON-34 |
| INV-CON-35 | Enrollment keeps shared per-source/device/code budgets and bounded allocations under floods while authorized work keeps its reserves | [ARCH] (MVP §15 L1023, §18 L1340; CHECK §H2 L66) | CT-CON-35 |
| INV-CON-36 | Node and console authorities are distinct: a token for one is rejected by the other regardless of route prefix | [ARCH] (ADMIN §1.3 L68; DIST §6 L147); audience mechanism [PROPOSED] (SEAM-14) | CT-CON-36 |
| INV-CON-37 | Console administrators authenticate only through the console's own authority; node-local credentials are never forwarded | [ARCH] (ADMIN §1.3 L58) | CT-CON-37 |
| INV-CON-38 | No debug relay, second card listener or delegated relay credential exists; a stopped core means an unavailable channel, reported honestly as disconnected/stale | [ARCH] (ADMIN §9.5 L340; PDE §4 L74; DIST §2.1 L59; MVP §23 L1756) | CT-CON-38 |
| INV-CON-39 | After reconnect, identity, binding, mode epoch and session authority are revalidated and the operation journal reconciled before any retry of an uncertain request | [ARCH] (ADMIN §9.5 L342; PCFG §7 L199; PDE §5 L115) | CT-CON-39 |
| INV-CON-40 | SSH recovery never installs plugins or providers; delivery resumes through the channel | [ARCH] (ADMIN §9.5 L342; PDE §2 L27; PCFG §7 L199; DIST §2.2 L73) | CT-CON-40 |
| INV-CON-41 | Frame headers are validated (magic, version, type, flags, reserved, length ≤ negotiated limit) before any body allocation; unknown critical CBOR keys and unknown required feature bits are rejected | [ARCH] unknown required ⇒ reject (MVP §4 L333); bounded parsers (MVP §7 L504); mechanism [PROPOSED] | CT-CON-41 |
| INV-CON-42 | Channel request expiry is enforced with the card's monotonic clock from receipt and never depends on synchronized wall clocks | [PROPOSED] (dev card clock > 1 year behind, brief §6) | CT-CON-42 |
| INV-CON-43 | At most one active channel session per device; a replica writes rollout state only under its current device lease generation | [PROPOSED] (realizes ADMIN §1.3 L68 shared identity) | CT-CON-43 |
| INV-CON-44 | Every structured channel and store payload has one deterministic encoding; golden fixtures pin it | [PROPOSED] | CT-CON-44 |
| INV-CON-45 | Packages are deployed only to cards whose admitted roles may execute them; excluded targets are listed with a reason | [ARCH] (DIST §5 L136); listing [PROPOSED] | CT-CON-45 |
| INV-CON-46 | The PDK uses the production enrollment, channel and package framework; no alternate installer, SCP path, mock control service or separate development transport exists | [ARCH] (PDE §1 L15; DIST §2.2 L73; MVP §20 L1532; COV §3 L81) | CT-CON-46 |
| INV-CON-47 | Package and provider deliveries are pinned to exact digests; no silent latest-version change | [ARCH] (MVP §15 L1079; MKT §4 L165; DIST §4 L119) | CT-CON-47 |
| INV-CON-48 | The console's keys (TLS, device-management CA, desired-state signing) are distinct from publisher, marketplace, license, KMS and cluster identity roots and cannot sign releases; the actual algorithm of every issued credential and signature is recorded | [ARCH] (DIST §4 L121; DIST §2 L37; MKT §13 L669; MKT §14 L685); key set [PROPOSED] | CT-CON-48 |
| INV-CON-49 | A job that affects active roles activates one node at a time, after an offline-safety/quorum check, and a node counts as done only after health validation and the post-update admission that `nv-stx-verifier` issues (observed by the console, never granted by it) | [ARCH] appliance updates one node at a time (MVP §15 L1081); bounded rolling groups with offline-safety checks (DIST §5 L138; MVP §3 L212); post-update admission before resuming (MVP §17 L1202); groups of one for every active-role job [PROPOSED] default of OD-CON-27 | CT-CON-49 |
| INV-CON-50 | Every plugin, transform, encryption or system-provider update, replacement, configuration edit, disable or removal delivered by a job surfaces the same informational warning through console API and CLI and never adds a confirmation step | [ARCH] (MVP §20 L1454; MVP §18 L1337; MKT §17 L751; DIST §5 L140) | CT-CON-50 |
| INV-CON-51 | A desired-state receipt is accepted only for the card's own console, node and binding generation and a strictly greater revision, and it executes nothing | [PROPOSED] (signed versioned desired state, MVP §15 L1027; replay/rollback pattern of MVP §10 L728) | CT-CON-51 |
| INV-CON-52 | The console never competes with an existing DPF, network or fleet owner's reconciliation; bare-package installation and empty-host recovery do not depend on any controller | [ARCH] (MVP §3 L212; NVI §2 NVI-04 L43); exclusion mechanism [PROPOSED] (OD-CON-28) | CT-CON-52 |
| INV-CON-53 | New installations and updates require trust evidence within the configured maximum age; restoring a console store or an old policy snapshot cannot revive a revoked release | [ARCH] new installations and updates need trust evidence within the configured maximum age, with rollback/freeze protection (MKT §13 L667); a restored console store or old policy snapshot never revives a revoked release in the baseline [PROPOSED] (stated by the architecture for confidential deployments, MKT §13 L667); console-side gate [PROPOSED] | CT-CON-53 |
| INV-CON-54 | A pending enrollment request is superseded or cancelled only by a newer request signed by the same card key or by the card itself with its device code and proof of possession; requests under another key for the same `node_id` never cancel it | [PROPOSED] (keeps the bounded enrollment of MVP §15 L1023 available under the floods of MVP §18 L1340) | CT-CON-54 |
| INV-CON-55 | (0.5) A binding in `Transferring` can have its credential revoked or be unregistered exactly as in `Active`. A transfer never makes either one refused; at the host-journal audit floors and the state budget the batch is classified as SEAM-13 §3.3 item 8 says. Either one cancels the pending transfer in the same journal batch. A transfer completes only if, at commit, its old binding is still `Transferring` and its claim still pending, so a cancelled transfer never activates a binding, and a discarded `ta_id` is never accepted again | [ARCH] revocation works with the console offline; no indefinite offline management authority (ADMIN §1.3 L74); rebinding only through the owner workflow or local recovery (DIST §3 L96) + [PROPOSED] the two transitions and the commit precondition (§3.5.2) | CT-CON-55 |

## 5 Versioning and compatibility

| Item | Rule | Tag |
|---|---|---|
| Seam version | `SEAM_VERSION = "0.1"` in `nv-stx-console-proto`; equals this document's version | [PROPOSED] (brief §4) |
| Frame version | `frame_version = 1`; a new header layout is a new version, negotiated only by reconnecting; a card and console of different frame versions fail closed with `CON_PROTOCOL_VERSION` | [PROPOSED] |
| Protocol minor | HELLO/HELLO_ACK `proto = [1, minor]`; additive keys and feature bits within major 1 | [PROPOSED] |
| Unknown required | unknown required feature bit or critical CBOR key ⇒ reject, never strip | [ARCH] (MVP §4 L333; MKT §9 L493) |
| Console REST API | `/v1` OpenAPI with SEAM-17 conventions; additive fields; breaking change ⇒ `/v2` alongside `/v1` for one minor release | [PROPOSED] |
| Enrollment schema | `nv-stx.device-authorization-request.v1`; unknown major ⇒ `CON_SCHEMA_UNSUPPORTED` | [PROPOSED] |
| Journal payloads `0x8020`, `0x8021` | `payload_version` per record; records are critical (bit 15), so an older agent that meets a newer critical payload goes read-only for that journal rather than misreading floors (SEAM-19 rule) | [ARCH] compaction keeps security records (MVP §3 L206); mechanism [PROPOSED] |
| Core upgrade across seam versions | the new core reads old binding payloads; a downgrade below a payload version is refused by anti-rollback (SEAM-19 `security_version`) | [ARCH] preserve console identity across core upgrade (ADMIN §1.1 L38) |
| Version window | a console supports agents of the current and previous two `proto` minors; an agent supports consoles of the current and previous minor | [PROPOSED] |
| M0 freeze | enrollment trust contract (ceremony messages, identity fields with SEAM-13, binding payloads, credential profile) and channel v1 framing are frozen at M0 | [ARCH] (MVP §21 L1566; DIST §6 L153) |
| Graphical console and marketplace | later clients of the same APIs; no second configuration mechanism | [ARCH] (MVP §15 L1029, L1035; DIST §6 L153) |
| Deployment-profile changes | falling back from embedded to shared ingress-only DPU nodes changes no console contract | [ARCH] (MVP §19 L1398) |

[PROPOSED] (#1160, lane nv-stx3) Proto major must be 1; any minor is accepted (§5's window).

## 6 Failure semantics

### 6.1 Error codes (`schemas/errors/con.v1.toml`, domain `0x17`)

Kinds and retry classes are SEAM-20's vocabulary; names and meanings proposed here; the six codes SEAM-20 §3.6
already lists keep their kinds.

| Ord | Code | Kind | Retry | Meaning |
|---|---|---|---|---|
| 1 | `CON_CHANNEL_DISCONNECTED` | `transport_failure` | `reconcile` | Channel lost with requests in flight |
| 2 | `CON_BINDING_STALE` | `fenced` | `no` | Binding generation, delegation revision or binding state no longer current |
| 3 | `CON_CREDENTIAL_REVOKED` | `fenced` | `no` | Credential generation revoked |
| 4 | `CON_CREDENTIAL_EXPIRED` | `unauthenticated` | `after_change` | Re-authorization required (§3.6.3) |
| 5 | `CON_AUTHORIZATION_CONSUMED` | `state_conflict` | `no` | Single-use authorization already consumed |
| 6 | `CON_AUTHORIZATION_PENDING` | `not_ready` | `backoff` | Not yet approved |
| 7 | `CON_AUTHORIZATION_SLOW_DOWN` | `overloaded` | `backoff` | Poll faster than interval |
| 8 | `CON_AUTHORIZATION_DENIED` | `permission_denied` | `no` | Administrator denied |
| 9 | `CON_AUTHORIZATION_EXPIRED` | `state_conflict` | `after_change` | TTL passed; operator renews |
| 10 | `CON_FINGERPRINT_MISMATCH` | `permission_denied` | `no` | Approval or request fingerprint differs |
| 11 | `CON_WRONG_CONSOLE` | `misdirected` | `no` | Expected console identity differs |
| 12 | `CON_ENROLLMENT_BUDGET_EXHAUSTED` | `overloaded` | `backoff` | Pre-auth budget (§3.4.6) |
| 13 | `CON_OWNER_CONFLICT` | `state_conflict` | `no` | Card owned by another console without transfer authority |
| 14 | `CON_TARGET_MISMATCH` | `permission_denied` | `no` | Request target is another node (cross-card replay) |
| 15 | `CON_REPLAY_REJECTED` | `permission_denied` | `no` | Sequence or request ID reused |
| 16 | `CON_REQUEST_EXPIRED` | `deadline_exceeded` | `no` | TTL elapsed before dispatch (nothing executed) |
| 17 | `CON_ACTION_NOT_DELEGATED` | `permission_denied` | `no` | Route not delegable or group not effective |
| 18 | `CON_AUTHORITY_MISMATCH` | `permission_denied` | `no` | Cluster-authority operation over a node channel |
| 19 | `CON_MODE_EPOCH_STALE` | `fenced` | `no` | Development epoch changed |
| 20 | `CON_ARTIFACT_UNVERIFIED` | `permission_denied` | `no` | Artifact not verified or staged for this mode |
| 21 | `CON_UNSIGNED_REJECTED` | `permission_denied` | `no` | Unsigned/development-only artifact at a production-role console |
| 22 | `CON_IMPORT_REFERENCE_MUTABLE` | `invalid_argument` | `no` | Tag or digestless reference |
| 23 | `CON_IMPORT_SOURCE_POLICY` | `permission_denied` | `no` | Host, redirect or size outside source policy |
| 24 | `CON_IMPORT_UNAVAILABLE` | `dependency_unavailable` | `backoff` | Registry unreachable |
| 25 | `CON_TARGET_INCOMPATIBLE` | `runtime_abi_incompatible` | `no` | Console precheck: platform facts do not match |
| 26 | `CON_TARGET_INELIGIBLE` | `state_conflict` | `after_change` | Not registered, not delegated, wrong mode or role |
| 27 | `CON_SAFETY_UNSAFE` | `insufficient_capacity` | `after_change` | Offline-safety verdict unsafe or unknown |
| 28 | `CON_CHANNEL_BUSY` | `overloaded` | `backoff` | Queue or stream limit reached |
| 29 | `CON_PROTOCOL_VERSION` | `protocol_violation` | `no` | Frame or proto version unsupported |
| 30 | `CON_SCHEMA_UNSUPPORTED` | `invalid_argument` | `no` | Unknown enrollment schema major |
| 31 | `CON_SESSION_SUPERSEDED` | `transport_failure` | `client_restart` | A newer session for the device took over |
| 32 | `CON_CACHE_EXHAUSTED` | `resource_exhausted` | `after_change` | Cache cannot admit without evicting pinned entries |
| 33 | `CON_CLAMP_MAP_FULL` | `resource_exhausted` | `after_change` | (0.6, OD-CON-29) The `ConsoleBinding` clamp map a new-binding reservation must write would hold more than 64 entries after settled entries are pruned (§3.5.1; a map of exactly 64 that the reservation does not grow succeeds). The reservation is refused alone at the card, before any journal write, and nothing is sent; never retried automatically, it needs operator action (§3.5.1 relief) |
| 34 | `CON_LAST_ADMIN` | `state_conflict` | `after_change` | (1.1) The last active `console.admin` cannot be demoted or removed; counted in the same console-store transaction as the write (nv-stx3 ruling, 8 Nov 2026) |
| 35 | `CON_LOGIN_TAKEN` | `already_exists` | `no` | (1.1) A console administrator with this login already exists (logins compared after the login route's normalisation; reachable only by `console.admin`) |

HTTP status: every CON code uses the SEAM-20 §3.21 per-kind status, except these per-code `http` overrides declared
in `con.v1.toml` [PROPOSED] (SEAM-20 §3.21 allows per-code overrides; they need SEAM-20 §3.6 approval):
`CON_AUTHORIZATION_PENDING` 400 and `CON_AUTHORIZATION_SLOW_DOWN` 400 (the RFC 8628 §3.5 token-endpoint pattern of
OD-CON-04), `CON_AUTHORIZATION_EXPIRED` 410, `CON_ENROLLMENT_BUDGET_EXHAUSTED` 429 (a per-caller pre-authentication
budget, like `ADM_PREAUTH_BUDGET` in SEAM-20 §3.21). §3.4.4 and §3.4.6 use these values.

Reused codes: `ID_KEY_POSSESSION_FAILED`, `ID_CERT_EXPIRED`, `ID_TIME_UNTRUSTED`, `ID_FLOOR_ROLLBACK`, (0.6)
`ID_REVOCATION_FEED_STALE` (SEAM-13); (0.6) `DM_GENERATION_OVERFLOW` (SEAM-02, §3.4.1, the card's local route
only; the console answers a sent `binding_floor` = `u64::MAX` with `CON_OWNER_CONFLICT`, §3.4.2);
`DEP_*` verification codes (SEAM-19) carried unchanged inside rollout errors; `ERR_IDEMPOTENCY_*`,
`ERR_OUTCOME_UNKNOWN`, `ERR_NOT_AVAILABLE`, `ERR_UNKNOWN_REQUIRED_CAPABILITY` (SEAM-20).

### 6.2 Failure behaviour

| Situation | Behaviour | Tag |
|---|---|---|
| Console unreachable at `console register` | The registration operation fails with the TLS/transport code. In one batch the pending `console_pairing` claim ends unconsumed and the pending `0x8021` binding is set to `removed`. No credential, generation or floor is written, and nothing is sent anywhere else; (0.6) the `removed` record keeps the reservation g its pending write made, which stays in the floor (§3.5.1; OD-CON-29) | [ARCH] no insecure bypass (DIST §3 L83); pending-record handling [PROPOSED] |
| Crash after redeem, before journal | On restart the card retries redeem with the sealed device code and gets the same credential; if the pending record is lost, a new request triggers the "re-issue" row of §3.4.3; (0.6) a new request carries a new reservation (§3.4.2) | [ARCH] reconcile by request identity (DIST §3 L87); mechanism [PROPOSED] |
| Journal append fails during binding write | Registration reported failed; credential not used; console sees no HELLO and re-issues on the next attempt | [ARCH] never acknowledge undurable mutations (ADMIN §1.1 L36) |
| Channel lost mid-request | In-flight mutations become `outcome_unknown`; §3.21 reconciles by operation key | [ARCH] (ADMIN §1.3 L74; PDE §5 L115) |
| Channel lost mid-transfer | Device `Waiting(ChannelUnavailable)`; resume by `GET …/uploads/{id}` ranges | [ARCH] (MVP §15 L1033) |
| Card verification fails | Device `Failed` with the `DEP_*` code; active installation unchanged | [ARCH] (DIST §5 L140) |
| Core upgrade, no reconnect within timeout | `Waiting(ChannelUnavailable)` + `ERR_OUTCOME_UNKNOWN`; never `Active`; PDK role reports for SSH/OS recovery | [ARCH] (DIST §2.2 L71; PDE §2 L27) |
| Mode changes during a job or session | Bound work fenced (`CON_MODE_EPOCH_STALE`); development acceptances become ineligible on the card | [ARCH] (DIST §2.1 L55; ADMIN §5.2 L200) |
| Credential revoked during queued work | Queue discarded; job items `Failed(CON_CREDENTIAL_REVOKED)` | [ARCH] revocation fences queued commands (ADMIN §1.3 L68; COV §5 L148) |
| Console store unavailable | Console refuses mutations and new sessions (no state change without a durable record); existing sessions answer reads from memory only if marked stale | [PROPOSED] |
| Offline-safety authority unavailable | `Unknown` ⇒ wait, then pause; never proceed | [PROPOSED] (follows the architecture's treatment of uncertainty as unsafe for placement, MVP §11 L793, and the quorum check of MVP §15 L1081) |
| Registry unavailable | Import `Failed(CON_IMPORT_UNAVAILABLE)`; cached artifacts remain deployable while their trust evidence is within `trust.max_age_s`; after that new installs/updates wait for a trust refresh (`DEP_REVOCATION_STALE`) | [ARCH] no per-request registry lookup, but new installations/updates need valid policy and a maximum age (MKT §13 L667) |
| Card clock wrong (fsp01: > 1 year behind after reboot) | Certificate validity checks fail with `ID_CERT_EXPIRED`/`ID_TIME_UNTRUSTED` until time is set; channel request expiry is unaffected (monotonic) | [PROPOSED]; time policy SEAM-06 |
| Two replicas drive one device | Lease generation guard rejects the stale replica's store commits; its session gets `GOAWAY(superseded)` | [PROPOSED] |
| Pre-auth flood | Budgets exhaust per source/device/code; authorized sessions and channels keep reserved capacity | [ARCH] (MVP §18 L1340) |
| Enrollment requests under a foreign key for a real card's `node_id` | Real card's pending request untouched; foreign requests capped and audited (`con.enrollment.key_conflict`); the administrator sees both fingerprints | [PROPOSED] (INV-CON-54) |
| Console store restored from backup | Trust policy re-read before jobs resume; HELLOs above the restored generations refused until local re-authorization | [ARCH] maximum age with rollback/freeze protection (MKT §13 L667); no revival of revoked releases in the baseline [PROPOSED] (stated by the architecture for confidential deployments, MKT §13 L667); mechanism [PROPOSED] (§3.24) |

Retry rules [PROPOSED]: the console retries `backoff` errors with `job.step_backoff_cap_s` (1 s doubling to 60 s, full
jitter) until `job.step_deadline_s` (default 30 min) expires, then records the last error on the device item; `reconcile` errors are resolved by reading state with the same operation key before any resend;
`no` and `after_change` errors stop the device's item and record the error (SEAM-20 retry classes).

## 7 Security and isolation

| Rule | Tag |
|---|---|
| The console sits outside the card trust boundary: its frames are untrusted input, its trace parents untrusted, and every authority decision is made on the card | [ARCH] card verifies independently (DIST §4 L121); trace rule [PROPOSED] (SEAM-18 §3.13) |
| The console's deployment credential is neither a publisher signing key nor a grant to read tenant objects; console login and transport identity cannot mint trusted signatures | [ARCH] (DIST §4 L121; ADMIN §1.3 L72) |
| Neither the console nor a tenant can turn an untrusted binary into an approved release by wrapping or re-signing it | [ARCH] (DIST §2 L37) |
| The console receives no customer plaintext, data keys or signing authority; it may move signed ciphertext-bearing artifacts within its scope | [ARCH] (CONF §15.1 L619) |
| Development mode and its artifacts cannot satisfy a confidential profile; owner key release and production admission reject them | [ARCH] (CONF §15.1 L621) |
| Registration authenticates enrollment, not data trust; the tenant separately enrolls authority and attested endpoints before key release | [ARCH] (CONF §12 L421) |
| Console administrators and node administrators are separate authorities; console approval cannot exceed the card-side ceiling | [ARCH] separate authorities (ADMIN §1.3 L58); ceiling [PROPOSED] |
| No insecure TLS option in any mode; private CAs use provisioned trust or an explicit CA file | [ARCH] (DIST §3 L83, §2.1 L55) |
| TLS, authentication, target identity, request scope, credential generation and replay protection are never disabled, including in development mode | [ARCH] (PDE §3 L62; MVP §3 L250; CPD intro L23) |
| Private package inventories and artifacts stay scoped; only globally admitted immutable code shares a cache; no customer data, plugin state, secrets or buffers in any cache | [ARCH] (DIST §4 L119; MVP §6 L490; MKT §4 L157) |
| Packages never inject JavaScript or HTML into the console origin; forms render from approved declarative metadata | [ARCH] (MKT §9 L304, L322; PCFG §5 L111) |
| Effective descriptors, configuration and options forwarded by the console are private scoped responses, never placed in a shared cache | [ARCH] (PCFG §3 L83) |
| The console never forwards an arbitrary vendor API to a card | [ARCH] (NVI §3 L138) |
| Recovery secrets never appear in console responses | [ARCH] (MVP §10 L678) |
| Copying a failed card's records to a replacement never inherits trust | [ARCH] (MVP §17 L1202) |
| Signed provider software delivered by the console is not automatically customer-authorized; the customer approves new measurements on code or security-configuration changes | [ARCH] (CONF §5.6 L247; CONF §15.1 L619) |
| Console or provider enrollment cannot supply an alternative namespace-owner trust policy | [ARCH] (CONF §5.7 L270) |
| A console session sees only what its authenticated role may decrypt; infrastructure and customer security/data powers stay divided | [ARCH] (CONF §12 L425) |
| Neither the marketplace nor the console receives live S3 requests or plaintext | [ARCH] (MKT §3 L109; CONF §15.1 L619) |
| Purchase, payment or marketplace publication cannot create code admission, bypass grants or activate a bucket | [ARCH] (COV §7 L196; MKT §13 L648) |
| Kernel grants and audit requirements stay mandatory whether or not the console is reachable | [ARCH] (CPD §4 L160) |
| Audit records never contain the device code, credential private material, registry credential values or object names | [ARCH] audit without secrets (MVP §15 L1023); scope (MVP §16 L1091) |

Must never cross the seam: card private keys; node-local passwords; device code in any log; customer object data or
names; tenant authorization ledgers; data keys or KMS recovery material; publisher signing keys; shell commands;
remote mode-change requests.

## 8 Performance and resource budgets

Architecture targets (proposed engineering acceptance criteria, not measurements) [ARCH] (MVP §1 L50; MVP §3
L191-L206):

| Target | Relevance here |
|---|---|
| Core-owned mutable state ≤ 16 MiB | Binding, claims and channel records are bounded (binding ≤ 8 KiB with chain; consumed claims ≤ 256 entries per SEAM-13) |
| Package staging uses a separately bounded budget | Uploads and console transfers never consume the 16 MiB core state |
| Zero unsolicited external traffic unenrolled; enrolled maintenance measured separately | Channel exists only after explicit registration; heartbeat and renewal are the enrolled envelope |
| Idle wakeups ≤ 1/s average; idle CPU ≤ 0.1 % of one core | One heartbeat per 30 s idle; event-driven channel; no polling |
| Streamed verification/staging, serialized expensive work, low-priority bounded queues | Chunked uploads ≤ 8 MiB, frames ≤ 256 KiB, two concurrent transfers per card |
| Idle writes ≤ 1 MiB/day core-attributable (unenrolled baseline) | Enrolled: heartbeats write nothing to the journal; a credential renewal writes one `0x8021` update (≤ 8 KiB) every 3.5 days; events are not journaled |

Proposed budgets [PROPOSED] (M0 measures on fsp01 and replaces them with qualified values):

| Measure | Proposed bound |
|---|---|
| Card channel resident memory (idle, connected) | ≤ 2 MiB plus negotiated windows (≤ 8 MiB session window during a transfer) |
| Card idle channel traffic | ≤ 4 KiB per heartbeat interval including TLS records; renewal ≤ 16 KiB per 3.5 days |
| Card CPU for a 1 GiB transfer | streamed SHA-256 at line rate of the management link; reported with the measurement |
| Console memory per connected card (idle) | ≤ 256 KiB |
| Console connected cards per replica | 4 096 |
| Console fanout | `max_parallel_transfers` per job (default 4) and a per-console egress budget configured on `S/package-sources` and the job; console disk = cache capacity + one in-flight import |
| Enrollment create latency (console) | ≤ 200 ms p99 at 50 creates/s excluding network |
| Pre-auth flood | Shared budgets of §3.4.6; authorized channel sessions retain reserved connections (SEAM-12 `mgmt` reserve of 8) |

## 9 Stage applicability

The only development hardware is the fsp01 BF3 (B3220 P-Series, firmware 32.50.1002, BFB
`bf-bundle-3.5.0-89_26.07_ubuntu-24.04_prod` / DOCA 3.5.0098, Ubuntu 24.04.4, kernel 6.8.0-1030-bluefield, glibc 2.39,
Secure Boot on; operator decision, 1 November 2026 (D26)). What it can and cannot prove
for this seam [PROPOSED] assessment:

| fsp01 fact (brief §6) | Consequence for CON |
|---|---|
| One card, no BF4 | One card end of every contract is provable; fanout, partial fleet failure, rolling groups, cross-card replay between two real cards and console HA failover with real cards are not. BF4 results (M0 BOM "selected BF3 and BF4 SKUs", MVP §21 L1570; M1 3-4-node BF4, MVP §21 L1571) need BF4 hardware |
| Data disk `/mnt/kingston1tb` is the fsp01 host's NVMe exported over NVMe-oF/RDMA | The channel, enrollment and empty-host delivery need no data disk (PDE §8 L161). Provider slices delivered over the channel in DEV-0 (CP-014 XFS etc.) run against a host-exported volume that does not meet MVP §1 constraint 3 (MVP §1 L48): label such results development-only. The console host and the data disk share the fsp01 host, so a host reboot is not a "console loss only" test |
| Clock > 1 year behind after reboot, no time sync | Certificate validity checks fail (`ID_TIME_UNTRUSTED`/`ID_CERT_EXPIRED`) until time is set from the host; set it before every registration or channel test (OD-CON-22); request TTLs are monotonic and unaffected (INV-CON-42) |
| Management reachability: `oob_net0` 10.9.1.2/16; `tmfifo_net0` is rshim only | Whether `oob_net0` reaches the console host is OD-NET-14; tmfifo is never used for the channel (SEAM-12 §3.18) |
| No Rust toolchain, gdb or lldb on the card | Matches the "no compiler on the card" rule; on-demand GDB/LLDB core stepping (outside this seam's channel) needs a qualified debugger installed first |
| Card idles at 84-91 °C; the SSD dropped off the bus on 29 Oct 2026 | Runs carry a `card-guard` heartbeat timeout and pull back only on a throttle signal, with temperatures recorded and no run-length cap; the 30-minute quiescent and 24-hour drift runs (PDE §8 L171; CT-CON-10, CT-CON-12) are in scope on fsp01 (operator decision, 1 November 2026 (D25)); BFB and firmware change only as a recorded upgrade the operator authorised (D26 authorises the latest GA BFB; any other change needs the operator's go) |
| Existing resident software (kubelet, OVS, DMS, XLIO) | The enrolled channel cost is measured against this baseline, not an idle card |

| Stage | Frozen / built / qualified for CON | Provable on the single fsp01 BF3 | Needs more hardware |
|---|---|---|---|
| **M0** Hardware and SDK feasibility | [ARCH] freeze the console enrollment contract with the native Rust artifact/signature/ABI contracts and record core-bootstrap procedure and measured presets (MVP §21 L1566; DIST §6 L153). [PROPOSED] content of that freeze: §3.4 messages, identity fields with SEAM-13, journal payloads `0x8020`/`0x8021`, credential profile, action groups; channel `nvcc/1` v1 framing, HELLO, envelopes, feature bits; console OpenAPI v1 draft; `con.v1.toml`; rollout state table; golden fixtures; `/dev/v1` extension schemas with SEAM-17 [ARCH] (PDE §4 L78). A stub console-to-card round trip with proto-crate test tooling (WP-M0-08 task 8) satisfies the M0 freeze; the real console slice is DEV-0 WP-D0-10, extended by DEV-1 WP-D1-01/-02 (operator decision, 31 October 2026 (D17)) | Core bootstrap over SSH (procedure recorded in M0, WP-M0-08 task 7); enrollment and one channel round trip between a workstation console stub and a card stub over real TLS 1.3, one chunked upload with resume, and the idle channel cost measured on the card, all with the proto-crate test tooling (WP-M0-08 task 8; D17); `console register` against the real console and channel measurements against the real agent run on the DEV-0 increment (WP-D0-10, WP-D0-12) (BF3 only) | BF4 card for the BF4 half of the M0 BOM; none for the contract freeze itself |
| **DEV-0** Physical core/channel foundation | [ARCH] (PDE §7 L145; MVP §21 L1560; PDE §7 L151): verified core bootstrap, dormant vs enabled-empty TLS management, registration with the PDK console over the actual channel with zero plugins, local development enablement after drain, an unsigned valid development plugin transferred through the same package API and rejected outside the mode, then real provider slices installed through the same framework; prove enrollment and package receipt before waiting for any CP provider. [PROPOSED] restart reconciliation of binding and pending operations | Everything in the left column on the fsp01 card with the PDK console on the fsp01 host or a workstation, after setting the card clock. Provider-slice results on `/mnt/kingston1tb` are development-only (host-exported NVMe-oF) | A card that owns or directly accesses its disks for any storage claim |
| **DEV-1** Developer environment | [ARCH] (PDE §7 L146; MVP §21 L1561; DIST §3 L92): `/dev/v1` sessions over the channel, unsigned iterative deployment after local enablement, console/CLI/MCP sessions, core trace/dump/SSH restart recovery with honest disconnect reporting, no custom relay or alternate installer/listener, `/nv-dev-core` scoped approval. [PROPOSED] `channel.dev` feature, core upgrade over the channel with expected disconnect and reconnect reconciliation | All single-card behaviour, including core pause/crash and epoch fencing of a session | Debugger installation for optional live core stepping (not a channel feature) |
| **DEV-2** Reference plugin proof | [ARCH] CP-007/CP-008 built, deployed, diagnosed, fixed and rerun through published tooling without manual signing (PDE §7 L147; MVP §21 L1562). [PROPOSED] evidence records binding, `development_epoch` and delivered/loaded digests | Yes (storage-backed scenarios carry the NVMe-oF label) | — |
| **DEV-3** Parallel package delivery | [ARCH] remaining packages through the same environment; contract changes rerun real consumers (PDE §7 L148; MVP §21 L1563); the same artifacts exercise production signing/admission as a separate release test (DIST §6 L153) | Single-card signed path through a production-role console, offline directory import, signature/provenance/target rejection cases | Fanout to more than one card |
| **DEV-4** Continuing qualification | [ARCH] actual multi-card failure tests and BF3/BF4 qualification through M1-M3, independent nodes/failure domains, restored production state with debug disabled (MVP §21 L1564; PDE §7 L149); claim replay, revoked/rebound controllers, partial rollout and floods across members (MVP §18 L1340, L1362). [PROPOSED] console HA replicas (OD-CON-01) | Single-card parts of floods, revocation and production re-entry | ≥ 3-4 cards for groups, partial failure and safety checks; BF4 cards for production profiles |
| **M1** Minimal functional MVP | [ARCH] real headless console registry/distribution API and CLI and built-in card registration/receive/verify APIs, independent of the graphical console and marketplace (MVP §21 L1566; ADMIN §1.3 L58; COV §5 L144); ADMIN §8 evidence 10 (L259); MVP tests 33, 38, 44 (L1340, L1350, L1362); MKT acceptance 32 (L772); CPD §6 L255; full real-card development loop (ADMIN §9.5 L346) | Evidence 10 on one real BF3 (empty plugin directory, pairing, code approval, login, signed import, resume, per-card result, rejection cases, offline upload, binding removal); ADMIN §9.5 L346 loop | 3-4-node BF4 cluster for per-card fleet results, partial fleet failure and credential revocation during queued multi-card work (COV §5 L148; MVP §21 L1571) |
| **M2** Complete storage and security features | No new CON contract [PROPOSED]; rollout groups gain EC-aware safety through SEAM-11 once CP-012 EC exists (MVP §21 L1572); regression of all CON tests | Regression | EC/rack checks need multiple racks or rack-labelled cards with real failure domains |
| **M3** Production and scale qualification | [ARCH] signed offline updates, 8-64-node rolling upgrades, revocation/upgrade/restore tests (MVP §21 L1573). [PROPOSED] console HA and console-loss soak through console jobs | Single-card soak and footprint drift only (`card-guard` heartbeat, throttle-signal pull-back, D25) | 8-64 BF4 nodes; at least two console replicas on separate hosts |

M4 (optional): graphical console and public marketplace portal consume these APIs unchanged [ARCH] (MVP §21
L1574; MKT §13 L648).

## 10 Conformance tests

| ID | What | Level |
|---|---|---|
| CT-CON-01 | After registration: no cluster membership, no service role, no tenant grant, no key lease, data readiness false; management ready | real-card |
| CT-CON-02 | Search channel captures, console store, logs and journal for the `MK` private key; generation on the card only | real-card |
| CT-CON-03 | Redeem with wrong PoP, expired authorization, replayed `poll_seq`, CSR for another node, approval at another console: all rejected | unit + real-card |
| CT-CON-04 | Approve with the correct user code but wrong fingerprint fails; redeem without device code fails | unit |
| CT-CON-05 | Device code absent from CLI output, card logs, console logs, audit and admin GETs; local password never on the wire to the console | real-card |
| CT-CON-06 | Duplicate create (same `request_id`), duplicate redeem after success: same credential, one registered device | unit + golden-fixture |
| CT-CON-07 | Failpoint `agent.journal.after_append_before_fsync` during binding write: no success reported; retry yields one binding | real-card |
| CT-CON-08 | Second console registration attempt without transfer: `CON_OWNER_CONFLICT`; PDK cannot seize a production-owned card | real-card |
| CT-CON-09 | Reused user code, claim reset or replayed transfer authorization never rebinds | unit + real-card |
| CT-CON-10 | Console offline 24 h, console store wiped, provider removed: card stays bound, floors unchanged | real-card |
| CT-CON-11 | Unregister: customer data, cluster association and providers unchanged; local management usable (ADMIN evidence 10) | real-card |
| CT-CON-12 | Unenrolled core: zero outbound packets over 30 min; channel disabled: zero | real-card |
| CT-CON-13 | TLS 1.2 or 0-RTT attempt rejected; no listener added on the card | real-card |
| CT-CON-14 | Channel requests for `/local/v1`, `/v1/recovery`, a cluster route, an undeclared path: rejected | unit + real-card |
| CT-CON-15 | Frames with wrong target, stale generations, reused `seq`/`request_id`, expired TTL: rejected before dispatch | unit + golden-fixture |
| CT-CON-16 | Revoke on the card with console offline, then reconnect: HELLO refused; queued console work fails `CON_CREDENTIAL_REVOKED` | real-card |
| CT-CON-17 | Kill the channel at every step of a deployment; reconnect; no duplicate installation, no lost progress | real-card |
| CT-CON-18 | Stop the console during S3 load: no S3 errors attributable to it; new jobs pause | real-card |
| CT-CON-19 | Card firewall allows only the console endpoint; full deployment works; no marketplace DNS lookups from the card | real-card |
| CT-CON-20 | Console precheck passes a tampered artifact (fixture with console trust patched); card rejects it | real-card |
| CT-CON-21 | Interrupted/duplicate chunk transfer across console restart resumes with identical bytes; partial package never executable | real-card |
| CT-CON-22 | Upload complete without install: job state `Staged`, card shows no active change; lost connection during install never `Active` | real-card |
| CT-CON-23 | Distribution of a bucket plugin leaves every bucket binding unchanged and tenant installations absent | real-card |
| CT-CON-24 | Change permissions or remove a target after job creation: next action refused with reason | unit + real-card |
| CT-CON-25 | One failed target out of N: job `CompletedWithFailures`, per-card states visible | multi-card |
| CT-CON-26 | Labels/rack tags cannot widen a target set beyond registered, delegated devices | unit |
| CT-CON-27 | Safety `Unsafe`/`Unknown` stops activation; staging continues | unit + multi-card |
| CT-CON-28 | Failed activation: no automatic rollback; explicit failure status; previous active unchanged when failure precedes switch | real-card |
| CT-CON-29 | Every console route, channel op, desired-state field and `/dev/v1` call scanned for a mode change: none exists; attempts rejected | unit + real-card |
| CT-CON-30 | Unsigned artifact: rejected in production mode; accepted in development; mode change mid-upload fences it; production re-entry rejects it | real-card |
| CT-CON-31 | Core upgrade over channel with expected disconnect; completion only after reconnect with expected loaded digest; core via plugin route rejected | real-card |
| CT-CON-32 | Console store schema scan: no object names/content, tenant authorization or TiKV data; console has no TiKV client linked | unit |
| CT-CON-33 | Import with tag, foreign redirect, oversize artifact: rejected; card never sees registry credentials | unit + real-card |
| CT-CON-34 | Disconnect a card for 2 h: `Unreachable`, not removed | real-card |
| CT-CON-35 | MVP test 33 enrollment flood across sources/devices/codes with a concurrent authorized deployment | real-card (single), multi-card (across members) |
| CT-CON-36 | Node token at console, console token at card: rejected by audience | unit + real-card |
| CT-CON-37 | Console login only through console `/v1/auth/sessions`; node credentials rejected | unit |
| CT-CON-38 | Pause the core: console shows disconnected/stale; no extra listener or relay process on the card | real-card |
| CT-CON-39 | After SSH restart: reconnect revalidates binding and epoch and reconciles operations before any resend | real-card |
| CT-CON-40 | Attempt to deliver a plugin over SSH through PDK tooling: refused; delivery only through channel | real-card |
| CT-CON-41 | Fuzz `FrameHeader::decode` and CBOR bodies (cargo-fuzz); oversize length rejected before allocation; unknown critical key rejected | unit (fuzz) |
| CT-CON-42 | Card clock set 1 year back: request TTL behaviour unchanged; certificate checks fail with `ID_TIME_UNTRUSTED`/`ID_CERT_EXPIRED` until time is set | real-card |
| CT-CON-43 | Two console replicas: a card connects to both; only one session survives; stale replica's rollout writes refused | real-card (one card, two console hosts) |
| CT-CON-44 | Encode/decode round trip of every message equals golden bytes in `schemas/rpc/console/v1/fixtures/` | golden-fixture |
| CT-CON-45 | Job targeting a role-ineligible card lists it as excluded with reason | unit |
| CT-CON-46 | Grep/build check: no SCP installer, mock control service or second transport in PDK tools | unit |
| CT-CON-47 | Job without digest or with "latest" refused | unit |
| CT-CON-48 | Console keys cannot sign a release accepted by a card; a release signed with the device-management CA is rejected; issued credentials and receipts carry the recorded `alg` | real-card |
| CT-CON-49 | Core-upgrade job over 4 storage cards: `group_size > 1` rejected at create; activation one node at a time; next node waits for health and verifier post-update admission | unit + multi-card |
| CT-CON-50 | Install, update, configuration edit, disable and remove jobs each carry the node's structured warning in `warnings[]`; no request field or step asks for confirmation | unit + real-card |
| CT-CON-51 | Desired-state receipt with lower/equal revision, another node, another console or old binding generation: rejected; accepted receipt causes no node mutation | unit + golden-fixture |
| CT-CON-52 | Card reporting an external lifecycle owner: job lists it as excluded (`ExternallyManaged`); bare-package install and local recovery still work with no controller | unit + real-card |
| CT-CON-53 | Trust evidence older than `trust.max_age_s`: no new `Downloading` step; restore an old console store snapshot after a revocation: revoked release not delivered and HELLOs above restored generations refused | unit + real-card |
| CT-CON-54 | Flood creates for a real card's `node_id` under foreign keys: the real request stays `Pending`, foreign ones capped at 3 and audited; same-key resubmission supersedes | unit + real-card |
| CT-CON-55 | (0.5) Leaving `Transferring` (§3.5.2, INV-CON-55), once with a local transfer (§3.7.1) and once with a §3.7.2 offer. **PRESERVE:** a local revoke commits (binding `Revoked`, `revoked_credential_floor` at the old generation, claim cancelled, channel closed, no reconnect); a local unregister commits (`Removed`, floors kept, claim cancelled); a console-initiated revocation (`SESSION_ERROR(CON_CREDENTIAL_REVOKED)`) gives the same result as the local revoke; after a console-initiated revocation of a local transfer, unregister and a new registration with console B succeed (floors kept; (0.6) at the card's reservation, CT-CON-56). A HELLO refused with `CON_CREDENTIAL_REVOKED` (the card was offline at the revoke) gives the same result as the `SESSION_ERROR` at the binding's current generation (PRESERVE) and writes nothing at an older one (DENY); after a completed transfer, a `SESSION_ERROR(CON_CREDENTIAL_REVOKED)` in a session of the old binding never touches the new binding (DENY). **DENY:** after each of them the new console's approval and redeem never activate a binding, and the binding never returns to `Active` by an abort. Race, with the redeem response held by fault injection until the revoke or unregister batch is durable: the late success journals nothing and leaves no `Active` binding. The re-offered `ta_id` is refused, also after a re-authorization (same `binding_generation`, `credential_generation + 1`) inside the authorization's `not_after`, while a fresh `TransferAuthorization` (new `ta_id`) from the re-authorized console is accepted. `SESSION_ERROR` with any other code (`CON_BINDING_STALE`), a transport loss and a `GOAWAY` leave the binding and the transfer unchanged; a `SESSION_ERROR(CON_CREDENTIAL_REVOKED)` for a generation older than the binding's current one writes nothing and moves the channel to `Backoff`; inside the renewal overlap, the reconnect at the current generation is then refused and the handler gives the local-revoke result, a pending §3.7.2 transfer included (PRESERVE); and a server that fails the `console-pin` check never reaches the handler. **Race, other order (PRESERVE):** a completing batch that commits first wins: a later revoke of the old binding reports it already `Revoked` and changes nothing, and a later `DELETE` of it moves it `Revoked → Removed` (floors kept); neither touches the new binding. **Paired control:** with no revoke, the same transfer completes (§3.7.1), and the old console's `registration_state` becomes `Transferred` from `con.binding.released` (`transferred`), while a revoke during a transfer gives `Revoked` (`revoked`). **DENY (console side):** a card's `removed` notice gives `Revoked`, never the `Removed` tombstone, so a following registration with a different `MK` without `recovery: true` and `console:devices.recover` is refused; a notice never changes a `Revoked` or `Removed` record; a reason outside 1-3 or a missing body changes nothing. An offered authorization past its `not_after`, or more than 3600 s plus `identity.max_clock_skew_s` ahead, is refused, and one of the maximum `ttl_s` from a console clock ahead by less than that skew is accepted (PRESERVE). An abort or expiry after a committed revoke, unregister or completion writes nothing. **PRESERVE (approval, §3.4.3):** from a console `Revoked` record, a same-`MK` `reauthorization` re-authorizes (same binding, `credential_generation + 1`), as from `Registered`. **DENY (approval):** a `reauthorization` of a `Transferred` record's binding, and a `prior_binding` naming this console with another generation, are refused with `CON_OWNER_CONFLICT`; a different `MK` without `recovery: true` and `console:devices.recover` is refused from a `Revoked` or `Transferred` record for every claim kind, a `transfer` included. **PRESERVE (recovery):** a different `MK` with `recovery: true`, `console:devices.recover` and a greater `key_epoch` succeeds from a `Revoked` or a `Transferred` record. A notice during a renew overlap leaves no issued generation of the binding usable at the console. The audit-floor half is SEAM-13's CT-ID-71 | unit + real-card |
| CT-CON-56 | (0.6) OD-CON-29, the card-reserved binding generation and the clamp map (§3.4.1-§3.4.4, §3.5.1, §3.6.1-§3.6.4, §3.7.1, §3.7.2; SEAM-13 0.32 §3.16 rules 1-3 and §13 item 5). Owed with the binding code (DEV-0 WP-D0-10): no code exists, so none of these cases runs before it. **DENY (card, create):** a create at `binding_floor` = `u64::MAX` gives `DM_GENERATION_OVERFLOW` with no journal write and nothing sent; a create after a restart, before the first verified feed snapshot, gives `ID_REVOCATION_FEED_STALE` with no journal write; 64 stored entries, none settled, and one new entry (the map it must write would hold 65 after pruning) refuses with exactly `CON_CLAMP_MAP_FULL`, refused alone, no journal write, nothing sent. **PRESERVE (card, create):** at `binding_floor` = `u64::MAX` − 1 the reservation g = `u64::MAX` is made and accepted; the same create on a card with no feed at all proceeds after a restart; below the cap (63 stored entries plus one new) a reservation succeeds; at the boundary (64 stored entries, none settled, no new entry, so the map stays at exactly 64) a reservation succeeds and writes the 64; a retry with the same `request_id`, and a resume after a restart, carry the stored g and `binding_floor` (the console answers the same 201); a re-create after the journalled-then-sent crash window succeeds at the stored g; after A's unredeemed reservation of 6, a create to console B proposes 7, never 6. A mutant on the cap (64 read as 65, or the check removed) must turn the cap DENY green into a failure, and a mutant that refuses a map of exactly 64 (`≥ 64` for `> 64`) must fail the boundary PRESERVE. **DENY (console, create and approval):** a create whose body `binding_floor` differs from the one the `csr_der_b64` digest covers gives `ID_KEY_POSSESSION_FAILED`; a create carrying `binding_floor` = `u64::MAX` (only a non-conforming client sends one) gives `CON_OWNER_CONFLICT` (409), never `DM_GENERATION_OVERFLOW` or any other `internal`-kind code; a create whose g is at or below the console's record or `prior_binding` gives `CON_OWNER_CONFLICT`; a supersede under another `MK` supersedes nothing (the older request stays `Pending`, §3.4.6); a late approval or redeem of a superseded authorization fails. **PRESERVE (console):** a fresh console pairs a card whose floor is 7 at 8; a transfer A → B → C → A runs at strictly increasing generations; a same-`MK` create supersedes the console's own unredeemed reservation, cancels its device authorization and is audited `con.enrollment.superseded`. **DENY (card, redeem):** a 201 or a success body carrying a g other than the stored one gives `CON_OWNER_CONFLICT`, refused alone, and so does a success body whose `binding_generation` is the stored g but whose credential leaf's SAN `/binding/` segment is not (PRESERVE: both equal to g activates); a redeem of a pending record that a later reservation superseded gives `CON_OWNER_CONFLICT`, refused alone, and that record keeps counting in the floor; a re-authorization of a feed-revoked binding gives `ID_FLOOR_ROLLBACK` and journals nothing; renewal (`con.credential.renew`) and continuity rotation (`con.key.rotate`) of a covered binding give `ID_FLOOR_ROLLBACK` and journal nothing. **PRESERVE (card, redeem):** a re-authorization reserves nothing (the floor is unchanged); a re-authorization at its own generation after a local revoke commits; renewal and rotation proceed on a card with no feed. **Clamp (card):** DENY an entry `below 1000` applied at floor 7 is clamped to 8, and a later pairing at 9 is not covered; PRESERVE a legitimate revocation of the active generation still revokes it after the clamp. Restart: an entry first applied at floor 7 (clamp 8), a restart, and the snapshot re-delivering it at floor 8 leave the stored clamp 8 in force (DENY: a re-authorization of a binding below 8 is still refused, and the entry is never re-clamped to 9) and B's binding 8 uncovered (PRESERVE: a binding reserved after the first apply stays uncovered). Activation: after redeem moves the reservation to `active` (the active frame carries no key 22 or 23), a restart and a re-delivery at a higher floor read the stored clamp from key 23 of the newest reservation frame (§3.5.1), and it holds. Raise: DENY a re-authorization at 5 after entry X (`below 3` at floor 5, clamp 3) is raised to `below 6` (clamp 6). **Settled entries and pruning (card):** PRESERVE a settled entry (signed bound ≤ g_min) that the current set still holds is not re-written by the next reservation, and the map then admits a new entry; DENY binding A at 5, revoked locally and covered by X (`below 6`, clamp 6), whose snapshot then drops X: at the next reservation X is not settled (g_min 5 counts the `revoked` A), it stays in the map, and A's re-authorization at 5 is refused; a raised copy of a settled entry whose new signed bound is above g_min is stored as a first apply (PRESERVE: it covers the active generation when the new bound exceeds it) and a re-authorization at a generation it covers is then refused (DENY). (LOW-B) DENY: a non-`pending` frame carrying key 22 or 23 is refused by the decoder; PRESERVE: after activation, a fold that keeps the newest reservation frame verbatim leaves the map authoritative, and a re-delivered entry keeps its stored clamp after a restart. Mutant: the fold keeps only the newest frame per record, which fails the PRESERVE. (LOW-A) DENY: a local revoke of a `Revoked` binding whose key 21 equals its `credential_generation` writes no state batch (a no-op); PRESERVE: the defence edge Revoked → Revoked, reached only through a forged held record whose key 21 is below its `credential_generation`, raises key 21 to exactly `credential_generation` and changes no other field, and a second revoke is then a no-op | unit (card and console halves; owed with WP-D0-10) |

[PROPOSED] (#1160, lane nv-stx3) Also: the §10 fixture location (`schemas/rpc/console/v1/fixtures/` vs the crate's `tests/vectors/`), and a `channel.cddl`.

## 11 Related seams

| Seam | Relationship | Shared types / rules |
|---|---|---|
| SEAM-01 workspace-crates (WS) | Crate layering of `nv-stx-console-proto` (L1) and `nv-stx-console` (L7); console build targets (OD-WS-09) | L1 edges to `nv-stx-mgmt-api`, `nv-stx-telemetry` (OD-CON-20) |
| SEAM-02 domain-model (DM) | ID kinds and generations | `NodeId`, `CredentialGeneration`, `DevelopmentEpoch`, CON range `0x00C0-0x00CF` (`cs`/`dz`/`dj`/`gp`/`po`/`cn`/`ta`), MGT kinds `cb`/`nc`/`ds`/`db` (0x001A, 0x001B, 0x001D, 0x001E; 0x001C `ug` retired, core upgrades use `OperationId` 0x0017, OD-MGT-18), console-drawn kinds under the OD-DM-17 allowlist (CON range, `RequestId` 0x0016, `OperationId` 0x0017, `DevSessionId` 0x001D in the PDK role, SEAM-13 `EnrollmentGrantId` 0x00E8; SEAM-01 `[mint.kinds]`), `AuthorityScope::Console` (OD-AUZ-18), `ArtifactDigest` (SEAM-02 §3.7b; DEP semantics); (0.6) `DM_GENERATION_OVERFLOW` reused at a reservation from `binding_floor` = `u64::MAX` (§3.4.1) |
| SEAM-03 metadata-store (MD) | Independence: the console never reads TiKV/PD | INV-CON-32 |
| SEAM-06 locking-fencing (LK) | Trusted time for certificate validity; desired-state delivery of time policy is cluster-side | `ID_TIME_UNTRUSTED` |
| SEAM-11 cluster-topology (TOP) | Registration ≠ membership; rollout groups use the offline-safety check; topology tags are scheduling hints | `SafetyReport`, INV-TOP-40 |
| SEAM-12 network-topology (NET) | `console.api`/`console.pdk.local` listeners, E-01/E-17/E-18 egress, `mgmt` pre-auth class, dev-card addressing | listener codes `0x0050`, `0x0051`; OD-NET-14 |
| SEAM-13 service-identity (ID) | Key, fingerprint, CSR and credential profile; floors; unattended grant content | `NodeFingerprint`, `KeyEpoch`, `ConsoleBindingGeneration`, `EnrollmentGrant`, `ID_*` codes; (0.5) the §3.3 item 8 classification of the `0x8021` changes: `Transferring → Revoked` and `Transferring → Removed` (§3.5.2) are requested as `Recovery` rows (SEAM-13 0.31), written by the revoke and unregister routes and the card's named handler `con.binding.console_revoked` (§3.6.2), and the `transfer` claim's cancellation in those batches is Recovery-class (classified here). Until those rows exist, SEAM-13's mapping rule makes every operation that can write these exits ordinary, so this change lands with SEAM-13 0.31 or after it; (0.6) OD-CON-29, co-decided: SEAM-13 0.32 §3.16 "The `ConsoleBinding` subject" (rules 1-3), its §3.6 `csr` and `binding_floor` rows and its §6.1 `ID_FLOOR_ROLLBACK` and `ID_KEY_POSSESSION_FAILED` rows are SEAM-13's half, cited here and never restated; this seam writes the `binding_floor` field and the CSR digest bytes (§3.4.2), the reservation keys and the clamp map's encoding, cap, settled rule and relief (§3.5.1), the route answers `DM_GENERATION_OVERFLOW`, `ID_REVOCATION_FEED_STALE` and `CON_CLAMP_MAP_FULL` (§3.4.1), the mirror rule (§3.6.2) and the renewal and rotation feed check (§3.6.1, §3.6.4). Asked of SEAM-13: a rule 3 pointer to §3.5.1's settled entries, SEAM-13 0.33 (owed) |
| SEAM-14 authn-authz (AUZ) | Console sessions, audiences, `node.console-delegate`, console-plane `ActionId`s (§3.22) and requested console role presets | `ConsoleMgmt(ConsoleId)` audience |
| SEAM-15 key-provider (KEY) | Registration grants no keys; KMS client packages distributed here | INV-KEY-23 |
| SEAM-16 plugin-extension (EXT) | Packages delivered here; activation and bindings stay EXT | manifest `extension`, plugin-change warning, `PackageUploadId` (`pu`, 0x004E) for every upload session including core |
| SEAM-17 management-api (MGT) | Card routes invoked over the channel; route registry tags; `/dev/v1` schemas; `ChannelState`, `ConsoleBindingView` | `x-nv-stx-channel-group`, `DevBinding`, upload sessions, `ConsoleBindingId` (`cb`), `EnrollmentClaimId` (`nc`), `DevSessionId` (`ds`), `DebugGrantId` (`db`); core-upgrade `upgrade_id: OperationId` (SEAM-17 §3.15, OD-MGT-18); (0.5) the binding revoke and `DELETE` routes (§3.17.2) carry no state precondition, so they apply in `transferring` as SEAM-23 §3.5.2 now allows, with no SEAM-17 text change; `transfer` (claim kind 2, §3.17.1) is one of SEAM-23's claim kinds, so its cancellation in those batches is classified here; (0.6) OD-CON-29: SEAM-17 0.20 §3.17.1 kind 1 (redeem sets the non-pending keys other than `binding_generation`, which is the card's reservation already in the pending record; the active frame carries no key 22 or 23) and kind 2 (the card's reservation, binding floor + 1, accepted by the console, replacing `old + 1`), and §3.17.2's register and transfer routes, which name the three synchronous refusals of §3.4.1 as problem-document `detail_code`s with no new MGT code |
| SEAM-18 telemetry-audit (TEL) | Audit kinds `con.*`, C1 console store path, trace propagation | `TraceContext.parent_untrusted`; (0.6) the proposed kind `con.enrollment.superseded` (§3.25), for registration with the other `con.*` rows in `schemas/telemetry/audit-kinds.v1.toml` |
| SEAM-19 deployment-runtime (DEP) | `.nvx` container, verification and `DEP_*` codes, core upgrade mechanics (`nv-stx-updater`, §2), host journal records `0x8020`/`0x8021` and the CON fields of `0x8023`, development-mode state machine | `ArtifactDigest` (declared in `nv-stx-types`, SEAM-02 §3.7b, so `nv-stx-console-proto` needs no `nv-stx-package` edge), `ArtifactKind`, `VerificationRecord`; (0.6) SEAM-19 keeps every `0x8021` today (no fold runs; the t3c-2 plan for SEAM-19 0.44, when it lands, keeps `0x8021` outside its fold list). A later fold of expired or removed reservations keeps the maximum key 6 (`binding_generation`) and the newest reservation frame verbatim, the one that carries the authoritative clamp map, and never removes a reservation frame otherwise (§3.5.1); each reservation adds one record of up to about 5.8 KiB inside the host-journal state budget |
| SEAM-20 errors-retries (ERR) | `CON_*` registry, retry classes, idempotency keys | `ErrorStatus`, `con.v1.toml`; (0.6) `CON_CLAMP_MAP_FULL`, CON ordinal 33 (`resource_exhausted`, `after_change`, effect `none`, no per-code `http`), registered by SEAM-20 0.28 §3.6 "CON registration" |
| SEAM-21 admission-quotas (ADM) | Bounded management work queues; overload codes | kind `overloaded` (as `ADM_OVERLOADED`, `ADM_RATE_LIMITED`; SEAM-21 §6.1, SEAM-20 §3.6) |
| SEAM-22 kms-service (KMS) | KMS releases delivered; KMS recovery independent of the console | MVP §10 L678 |
| SEAM-24 backup-recovery (BAK) | Restore uses operator-supplied plugins, never console-retained old versions; console store backup is an operator procedure | MKT §16 L718 |
| SEAM-25 billing-metering (BIL) | None on the data path; console exports no billing data | — |
| SEAM-26 nvidia-platform (NVP) | Console shows qualified matrix rows only with evidence links; never forwards vendor APIs; external DPF/fleet lifecycle ownership reported through capabilities excludes cards from competing console jobs | NVI §3 L138, §6 L166, §2 NVI-04 L43; OD-CON-28 |

## 12 Open decisions

| ID | Question | Options | Recommended default | Decide by |
|---|---|---|---|---|
| OD-CON-01 | Console store backend and HA | (a) single active replica + local `NVJ1` journal and snapshots, HA later; (b) embedded Raft (e.g. openraft) from M1; (c) external SQL database | **Closed (1 November 2026, WP-M0-08 Gate A): (a).** The recorded default: (a) for M0-M1 behind the `ConsoleStore` trait; (b) qualified in M3; never the storage TiKV/PD | M0 |
| OD-CON-02 | Channel transport binding (ADMIN §1.3 L65 says "pull/control framing") | (a) h2 full-duplex POST stream; (b) WebSocket (RFC 8441 over h2); (c) HTTP/1.1 long-poll pull/push | **Closed (1 November 2026, WP-M0-08 Gate A): (a)**, with `transport.pull` and `transport.direct` (M3) as feature bits only. The recorded default: (a) default, (c) as feature `transport.pull` for proxy-hostile networks; direct HTTPS (DIST §4 L115) as optional `transport.direct` in M3 | M0 |
| OD-CON-03 | Channel body encoding | (a) deterministic CBOR (journal/ID alignment); (b) protobuf (SEAM-08 alignment) | **Closed (1 November 2026, WP-M0-08 Gate A): (a)**, deterministic CBOR bodies. The recorded default: (a) | M0 with SEAM-08, SEAM-19 |
| OD-CON-04 | Enrollment protocol shape (DIST §3 L86 "where that protocol is selected") | (a) RFC 8628 pattern with nv-stx extensions and `/redeem`; (b) custom challenge/response | **Closed (1 November 2026, WP-M0-08 Gate A): (a)**; SEAM-13 OD-ID-09 carries the same answer and closes in SEAM-13's pass. The recorded default: (a); route name `/redeem` instead of a separate token endpoint | M0 with SEAM-13 (OD-ID-09) |
| OD-CON-05 | Which process serves which `/v1/system/` route and how clients choose authority | (a) separate console listener/base URL + audience-bound tokens; (b) shared router with authority header | **Closed (1 November 2026, WP-M0-08 Gate A): (a)**, the same answer as SEAM-17 OD-MGT-31 (a) (#196) and SEAM-14 OD-AUZ-18 (#206); SEAM-17 OD-MGT-12 is closed in draft. The recorded default: (a) (with OD-AUZ-18, OD-MGT-12) | M0 |
| OD-CON-06 | Per-card state machine details: meaning of `waiting`, place of `verifying`, retry edges | as §3.18.2 or ADMIN's list verbatim | **Closed (1 November 2026, WP-M0-08 Gate A): §3.18.2**, the same answer as SEAM-17 OD-MGT-33 (a) (#196): SEAM-23 owns the graph, the node reports its local `Operation`/installation state and the console maps it. The recorded default: §3.18.2 (union of ADMIN and DIST; `waiting` with reason) | M0 with SEAM-19 |
| OD-CON-07 | Console process name, platform and HA model (DIST §4 L113 leaves them open) | name `nv-stx-console` (product owner); platform per OD-WS-09 | **Closed by operator decision, 1 November 2026 (D29 (4), DEV-4 Q12): name `nv-stx-console`; the production console targets x86_64 Linux on the off-card `mgmt-host`; workstation targets for the PDK; HA per OD-CON-01 (a).** This differs from the recorded default (aarch64 Linux) and corrects 0.2, which closed the row "as recommended" in error (0.3). SEAM-19 OD-DEP-16 records the same decision; SEAM-01 OD-WS-09's console half closes by D29 (4) in SEAM-01's own pass. The recorded default: adopt `nv-stx-console`; aarch64 Linux for production, workstation targets for PDK | M0 with SEAM-01, SEAM-19 |
| OD-CON-08 | Offline bundle container (MKT §13 L667) | (a) directory of `profile` + `.nvx` + trust timestamp; (b) new outer bundle format | **Closed (1 November 2026, WP-M0-08 Gate A): (a), as recommended**: an offline bundle is a directory of one `profile` artifact, the `.nvx` artifacts and a trust timestamp, with no new outer container; the `.nvx` container is SEAM-19 OD-DEP-07's, a bundle is never auto-installed (SEAM-19 INV-DEP-07) and an unsigned bundle is admissible only in development mode (SEAM-19 §3.15). The recorded default: (a): no new container | M0 with SEAM-19 |
| OD-CON-09 | Package source configuration route | `S/package-sources` vs fields on each import | **Closed (1 November 2026, WP-M0-08 Gate A): as recommended**: the console route `S/package-sources` (§3.16.1, §3.22) with write-only credential references; SEAM-17 §3.24.2 already lists the console `sources` verbs. The recorded default: `S/package-sources` with write-only credential references | M0 with SEAM-17 |
| OD-CON-10 | Scope and signing of console desired state (MVP §15 L1027 "signed, versioned desired state" covering networking, tenant/namespace lifecycle, endpoints, pools and service assignments, storage/lock policies, keys, identity, certificates, backup, observability, updates and topology tags; the carrier of each item is not stated) | (a) node-authority items only + signed receipts; (b) console authors cluster desired state | **Closed (1 November 2026, WP-M0-08 Gate A): (a), as recommended**: the console registry holds node-authority desired state only, with signed receipts that execute nothing (§3.15.2, §3.15.3, INV-CON-51); cluster desired state stays with the cluster authority (SEAM-11 rows 4 and 12, `NodeDesiredConfig` in SEAM-17 §3.22; SEAM-24 §2 relies on it for backup policy). The recorded default: (a); cluster desired state stays with the cluster authority | M0 with SEAM-17, SEAM-11 |
| OD-CON-11 | Expired credential recovery | (a) local re-authorization ceremony; (b) grace renewal with expired credential + PoP | **Closed (1 November 2026, WP-M0-08 Gate A): (a)**: an expired credential needs the local re-authorization ceremony; no grace renewal. The recorded default: (a) | M0 with SEAM-13 |
| OD-CON-12 | Home of console-administration CLI | (a) `nv-stxctl --authority console`; (b) separate binary | **Closed (1 November 2026, WP-M0-08 Gate A): (a), as recommended**: `nv-stxctl --authority console`, one CLI generated from both OpenAPI documents, as SEAM-17 §3.24 already states (§3.24.1 L2463, §3.24.2 L2480). The recorded default: (a): one CLI generated from both OpenAPI documents | M0 with SEAM-17 |
| OD-CON-13 | Custody of console keys (TLS, device-management CA, desired-state key) | (a) files 0600 on the console host; (b) HSM/TPM; (c) KMS-backed | (a) for PDK and M1 with documented rotation; (b) for production M3; never the customer KMS roots (MKT §13 L669) | M1 |
| OD-CON-14 | Owner-authorized remote transfer vs SEAM-17 "transfer never over the channel" | (a) opt-in group 8 set locally at registration; (b) local-only transfers | **Closed (1 November 2026, WP-M0-08 Gate A): (a), as recommended**: owner-authorized transfer only through action group 8, opted in locally at registration and off by default (§3.7.2). The SEAM-17 wording is already reconciled: SEAM-17 L1810 excludes console-binding transfer from the channel "except the owner-initiated `con.transfer.offer` when group 8 was opted in locally at registration", so no SEAM-17 edit is needed. The recorded default: (a) default off; reconcile SEAM-17 §3.17.4 wording | M0 with SEAM-17 |
| OD-CON-15 | Bounded unattended enrollment grant contents (DIST §3 L90) | SEAM-13 §3.6 rule 7 | **Closed (1 November 2026, WP-M0-08 Gate A): as recommended**; SEAM-13 OD-ID-10 (§3.6 rule 7) carries the same answer and closes in SEAM-13's pass. The recorded default: adopt SEAM-13 shape; never wildcard | M0 with SEAM-13 (OD-ID-10) |
| OD-CON-16 | Console access to cluster offline-safety reports and coexistence with CP-023 rollout | (a) console holds a read-only cluster service credential for `S/membership` safety; (b) console delegates active-role rollouts to cluster `S/upgrades` | (a), with node-level generation checks preventing concurrent orchestrators | M1 with SEAM-11, SEAM-17 |
| OD-CON-17 | Cache and artifact size defaults | 20 GiB cache, 2 GiB artifact | **Closed (1 November 2026, WP-M0-08 Gate A) as the interim default**: a 20 GiB cache and a 2 GiB artifact; DEV-0 code tags OD-CON-17, and WP-M0-20 revises the values from measurement through the change protocol. The recorded default: adopt; revise from M0 measurements | M0 |
| OD-CON-18 | Enrollment-claim verbs (ADMIN §1.3 L62 vs §9.3 L295) | one resource with `kind` (SEAM-17 OD-MGT-03) | **Closed (1 November 2026, WP-M0-08 Gate A): as recommended**, the same answer as SEAM-17 OD-MGT-03 (a) (#196: one resource with `kind` and the union of verbs); SEAM-13 OD-ID-11 carries it too and closes in SEAM-13's pass. The recorded default: adopt SEAM-17's: node `console_pairing`/`transfer`/`reauthorization` kinds here | M0 with SEAM-17, SEAM-13 (OD-ID-11) |
| OD-CON-19 | ID kind codes `0x00C0-0x00C6` and their prefixes | (a) as first proposed, with `PackageSourceId` `ps`; (b) as recorded in the SEAM-02 registry | **Closed (1 November 2026, WP-M0-08 Gate A): (b)**, as SEAM-02 OD-DM-20 (closed (a) in SEAM-02 0.5, #186) records. The recorded default: (b): SEAM-02 §3.2 (OD-DM-20) records `0x00C0-0x00CF` for CON, with `PackageSourceId` 0x00C4 under the tag `po` (`ps` is SEAM-16 0x004B `ProviderSelectionId`). MGT kinds are SEAM-02 0x001A, 0x001B, 0x001D and 0x001E (`cb`, `nc`, `ds`, `db`; `ds` is issued by this console in its PDK role, the others on the card); core upgrades use `OperationId` (`op`, 0x0017; SEAM-17 OD-MGT-18), so 0x001C `ug` is retired; uploads use SEAM-16 `PackageUploadId` (`pu`, 0x004E), with no `ul` kind | M0 with SEAM-02 |
| OD-CON-20 | Layer edges for `nv-stx-console-proto` | add L1 edges to `nv-stx-mgmt-api` and `nv-stx-telemetry`; or duplicate types | **Closed (1 November 2026, WP-M0-08 Gate A): add the edges**; `schemas/workspace/layers.toml` already carries both (`nv-stx-console-proto` → `nv-stx-mgmt-api` and → `nv-stx-telemetry`). The recorded default: add edges | M0 with SEAM-01 |
| OD-CON-21 | Core upload route naming (`artifact_kind=core` through `S/plugin-packages/uploads`, ADMIN §1.1 L38) | keep single uploads route; add `S/artifacts/uploads` alias | **Closed (1 November 2026, WP-M0-08 Gate A): as recommended**, the pointer to SEAM-17 OD-MGT-05 (a) (#196). The recorded default: keep single route with immutable `artifact_kind` (SEAM-17 OD-MGT-05) | M0 with SEAM-17, SEAM-19 |
| OD-CON-22 | Trusted time on cards for credential validity (fsp01 clock > 1 year behind) | require time sync before registration; console-supplied time; longer skew | **Closed (1 November 2026, WP-M0-08 Gate A): as recommended**; the DEV-0 prerequisite step sets the card clock from the host before registration. The recorded default: require trusted time (SEAM-06/SEAM-13); DEV-0 prerequisite step sets it from the host | DEV-0 with SEAM-06 |
| OD-CON-23 | Tenant-private package availability: console fanout or cluster placement service (DIST §5 L132) | (a) cluster placement service requests console jobs with `Scoped` cache visibility; (b) cluster-native distribution | (a) for M1; revisit at M3 | M1 with SEAM-16 |
| OD-CON-24 | One name and type for the development-mode counter: "mode epoch" (DIST §2.1 L51, L55; ADMIN §9.5 L336), "mode and transition generation" (PDE §3 L60), "mode generation" (PDE §4 L76, §6 L133) | (a) one field `development_epoch: DevelopmentEpoch` (SEAM-02 `Generation`, `NonZeroU64`, first value 1, monotonic, +1 at every enable and disable, persisted in SEAM-19 record `0x8050`), PDE terms are aliases; (b) separate mode epoch and transition generation | **Closed (1 November 2026, WP-M0-08 Gate A): (a)**: one field `development_epoch: DevelopmentEpoch`. PDE's prose terms map to that field and no alias field exists, consistent with SEAM-19 OD-DEP-12's recommended default ("`development_epoch` everywhere; no alias"; closes in SEAM-19's pass). The recorded default: (a) (§3.3) | M0 with SEAM-02, SEAM-17, SEAM-19 |
| OD-CON-25 | May a production-role console host development sessions for a card it already owns? PDE §3 L60 lets "the same logical console relationship" manage the card in both modes; ADMIN §1.3 L72 and DIST §2.2 L71 route development through the registered PDK controller | (a) no: production consoles never serve `/dev/v1`; the operator moves the card to a PDK console by local transfer (§3.7.1); (b) yes: a production console may enable its `pdk` role per device | **Closed (1 November 2026, WP-M0-08 Gate A): (a)**: production consoles never serve `/dev/v1`. The recorded default: (a): keeps unsigned artifacts out of production caches (§3.16.4) | M0 with SEAM-17 |
| OD-CON-26 | Registry protocol and identity mapping for imports: the architecture says only "OCI-compatible registry with ORAS", enterprise mirrors and offline export (MKT §2 L65; §13 L628) and illustrates `…@sha256:<release-digest>` (MKT §9 L352) | (a) OCI reference by OCI manifest digest plus a separately checked `expected_artifact_digest` (§3.16.1); (b) define the nv-stx release digest to equal the OCI manifest digest | **Closed (1 November 2026, WP-M0-08 Gate A): (a), the recorded default only**: an OCI reference by OCI manifest digest plus a separately checked `expected_artifact_digest` (§3.16.1), under SEAM-19 §3.14's OCI projection. The qualification of the registry auth schemes and the supported registry products against the selected registries stays an M0 verification obligation and is not claimed by this closure. The recorded default: (a); the OCI layout, artifact type and media types are SEAM-19's OCI projection (SEAM-19 §3.14, OD-DEP-07), which keeps `artifact_digest` as the identity; only the auth schemes and supported registry products are qualified in M0 against the selected registries, not assumed | M0 with SEAM-19 |
| OD-CON-27 | Group size for jobs that affect active roles: MVP §15 L1081 says appliance updates drain one node at a time; DIST §5 L138 allows bounded rolling groups with declared minimum availability | (a) groups of exactly one for active-role changes; (b) groups > 1 when the offline-safety report proves the whole group safe | (a) until M3 scale evidence justifies (b) through an architecture change | M3 with SEAM-11 |
| OD-CON-28 | Coexistence with an external DPF/fleet controller (MVP §3 L212; NVI §2 NVI-04 L43) | (a) cards reporting an external owner for an artifact kind are excluded from console jobs of that kind and the console only stages on request; (b) the console drives the controller through `PlatformLifecycleAdapter` | (a) for M1; (b) only with a qualified adapter (SEAM-26) | M1 with SEAM-26, SEAM-19 |
| OD-CON-29 | (0.5) Binding-generation arithmetic across consoles. The base rules give a transfer `prior + 1` (§3.4.2, §3.7.1; SEAM-17 §3.17.1 kind 2: `old + 1`) and a re-authorization or a repeated `console_pairing` the record's own generation (§3.4.3). So a transfer back to a console that already issued a higher generation for the node can repeat or undercut it (A issues up to 5, A → B gives 6, the card later pairs with C at 1, C → A gives 2); a re-registration at a console whose record is `Transferred` or `Revoked` repeats that record's generation; and a fresh console's first generation, 1, can fall below the card's binding-generation floor (SEAM-13 `FloorStore`, read from the `0x8021` records) or reuse a value its node-scoped `ConsoleBinding { node_id, below_binding_generation }` revocation subject already covers. Also undefined: a `prior_binding` that names this console when the console holds no record for the node, or only a `Removed` tombstone | (a) every new binding a console issues takes max(its record for the node, `prior_binding`) + 1, and the card checks only that a transfer increases the generation; SEAM-17 kind 2 then reads "max(record, prior) + 1"; (b) generations count per (node, console): SEAM-13's floor and revocation subject gain the console's identity; (c) the card names the next generation (its floor + 1) in the MK-signed create request, and the console issues it unless it already issued that value | **Closed in draft (5 November 2026)**: the card-reserved form, which has option (c)'s shape. The card names the next generation, its console-binding floor + 1, in the `MK`-signed create request (`binding_floor`, covered by the CSR digest), and the console accepts exactly that or refuses with `CON_OWNER_CONFLICT`; the console never picks one (§3.4.1, §3.4.2). Co-decided by nv-stx3 (SEAM-23) and nv-stx7 (SEAM-13), 5 November 2026, with SEAM-17's consent: the XO's (a), superseded by the A1 ruling into the card-reserved form. SEAM-13 0.32 §3.16 "The `ConsoleBinding` subject" (rules 1-3) is the card's half: the floor counts every reservation, a new binding activates only at its reservation, a feed-covered binding is not re-authorized, and a `ConsoleBinding` bound is clamped to floor + 1, stored in §3.5.1's clamp map (cap 64, settled entries, `CON_CLAMP_MAP_FULL`). Renewal and continuity rotation read the feed (§3.6.1, §3.6.4); the mirror rule is §3.6.2's; a `prior_binding` naming this console when it holds no record for the node, or only a `Removed` tombstone, stays `CON_OWNER_CONFLICT`, permanently. SEAM-17 0.20 §3.17.1 kinds 1 and 2 and §3.17.2 follow; SEAM-20 0.28 registers `CON_CLAMP_MAP_FULL`. SEAM-19 keeps every `0x8021` today (no fold runs; the t3c-2 plan for SEAM-19 0.44, when it lands, keeps `0x8021` outside its fold list); a later fold keeps the maximum key 6 and the newest reservation frame verbatim and never removes a reservation frame otherwise (§3.5.1). Residuals, all failing closed: (1) an entry whose bound is above a generation pending or active at its first apply still covers that generation (a new reservation recovers the card); (2) the verifier mirror keeps the unclamped bound, so verifier consumers can deny a binding the card accepts; (3) the journal grows by one `0x8021` per create, up to about 5.8 KiB each (the full map rides every reservation), while SEAM-19 keeps every `0x8021`, inside the host-journal share of SEAM-19's 16 MiB state budget, and a full budget refuses the create with `MGT_LOCAL_PERSIST_FAILED`; (4) an entry with a high signed bound is never settled, so 64 revocations from one hostile or erroneous console (each a new `id` under the mirror rule) block re-pairing permanently: unregistering stale `Revoked` bindings (§3.5.1) relieves only legitimate accumulation, and no other operator relief is defined; (5) the card does not refuse to activate a reservation that a later raised clamp covers (it is not re-authorized, and verifier consumers deny it); (6) because renewal reads the feed, a feed or verifier outage longer than the channel credential's lifetime ends console management, since renewal and re-authorization both refuse a stale set; local recovery remains | DEV-0, before WP-D0-10's binding code issues a generation (CT-CON-56), with SEAM-13 and SEAM-17 |

## 13 Change protocol

Files that must change together with this document (router skill `nv-stx-seams`; guarding skill
`.claude/skills/nv-stx-seam-console-distribution/SKILL.md`):

1. This document (bump **Version** and **Changelog**; IDs are append-only, retired IDs marked "Retired").
2. `crates/nv-stx-console-proto/**` and its `SEAM_VERSION`; every `// SEAM-23 INV-CON-NN` site.
3. `services/nv-stx-console/**`, `services/nv-stx-agent/src/console/**`, `tools/nv-stxctl/src/console/**`,
   `tools/nv-stx-plugin/**` (PDK console client, bootstrap), `tools/pdk-mcp/**`.
4. Schemas: `schemas/rpc/console/v1/*` (CDDL, frame types, features, fixtures),
   `schemas/openapi/nv-stx-console.v1.openapi.json`, `schemas/records/con/*`, `schemas/config/console.v1.schema.json`,
   `schemas/errors/con.v1.toml`, `con.*` rows of `schemas/telemetry/audit-kinds.v1.yaml`.
5. Neighbour items when touched: SEAM-17 route registry `x-nv-stx-channel-group` tags, `ChannelState`
   (`credential_expired` value) and §3.17.4 (transfer, OD-CON-14); SEAM-19 journal record ownership rows
   `0x8020`/`0x8021`/`0x8023`/`0x0031`/`0x0051`; SEAM-13 identity fields and tunables, and the §3.3 item 8 class of every
   `0x8021` transition (0.5: the two `Transferring` exits, written by the two routes and the card's named handler
   `con.binding.console_revoked`); (0.5) the decision of OD-CON-29 on binding-generation arithmetic across consoles,
   which moves SEAM-13's binding-generation floor and `ConsoleBinding` revocation subject and SEAM-17 §3.17.1 kind
   2's `old + 1` with it; (0.6) OD-CON-29 is closed in draft: a change to the reservation (§3.4.1, §3.4.2), the CSR
   digest bytes, keys 6, 22 and 23 or the clamp map's cap, settled rule or relief (§3.5.1), the mirror rule
   (§3.6.2) or the renewal and rotation feed check (§3.6.1, §3.6.4) moves with SEAM-13 0.32 §3.16 "The
   `ConsoleBinding` subject" (rules 1-3), §3.6's `csr` and `binding_floor` rows and its §13 item 5; with SEAM-17
   §3.17.1 kinds 1 and 2 and §3.17.2's register and transfer refusals; with SEAM-20 §3.6 "CON registration" for
   `CON_CLAMP_MAP_FULL`; and with any SEAM-19 compaction or fold of `0x8021`, which keeps the maximum generation and
   the newest reservation frame verbatim (§3.5.1). Owed to them: SEAM-13 0.33 (owed) a rule 3 pointer to §3.5.1's settled entries; SEAM-18
   the `con.enrollment.superseded` kind row; SEAM-02 ID rows; SEAM-14 console-plane
   `ActionId`s, console role presets and audience; SEAM-12 listener/egress rows; SEAM-18 audit kinds; SEAM-20 registry; SEAM-11 SafetyReport
   use; SEAM-16 change-warning schema copied into job records; SEAM-26 external lifecycle-owner capability
   (OD-CON-28).
6. Real-card scenarios under `tests/scenarios/console/` and golden fixtures, rerun on fsp01 for every contract change
   [ARCH] contract changes rerun real consumers (MVP §21 L1563; PDE §7 L148).

## 14 Source trace

| Requirement / statement | Citation |
|---|---|
| Small signed core-only package; no unsolicited traffic before enrollment | MVP §1 L16; MVP §3 L183-L189 |
| Graphical console is a later client | MVP §1 L28; MVP §15 L1029, L1035; MVP §21 L1574 |
| Console loss keeps serving authorized work | MVP §3 L80; DIST §4 L123 |
| Agent: enrollment, updates; no self-approval | MVP §3 L170 |
| Core-only package separate; signed release/profile manifest; one enrollment workflow | MVP §3 L175; MVP §23 L1736 |
| Unique identity on activation; explicit enrollment | MVP §3 L185; MVP §15 L1017 |
| 16 MiB core state; separate staging budget | MVP §3 L197 |
| Zero unsolicited traffic unenrolled | MVP §3 L200; ADMIN §1.2 L54; ADMIN §1.3 L74 |
| Streamed verification, bounded queues; don't weaken security for footprint | MVP §3 L204-L206 |
| One enrollment/configuration workflow selects roles | MVP §3 L218 |
| PDK: SSH/SFTP bootstrap, register PDK as console, same operations, one owner, SSH recovery | MVP §3 L240-L242; DIST §2.2 L69-L73; PDE §2 L27 |
| Development mode local-only, unsigned allowed, checks retained, disable → requalification | MVP §3 L244-L256; ADMIN §9.5 L332-L344; DIST §2.1 L51-L65; PDE §3 L56-L68 |
| Device admission independent of registration | MVP §3 L266-L274; MVP §15 L1023; DIST §3 L88; COV §2 L35 |
| Kit supplies headless console; same artifact framework; no public registry needed | MVP §4 L306-L314 |
| Recovery secrets never in console responses | MVP §10 L678 |
| Trust roots pinned through authenticated enrollment | MVP §10 L728 |
| No TLS 0-RTT on management/control endpoints | MVP §12 L868 |
| `console register` command and ceremony | MVP §15 L1020-L1023; DIST §3 L80-L88 |
| One logical console authority, transfer rules, never unclaimed | MVP §15 L1025; ADMIN §1.3 L68; DIST §3 L96 |
| Signed, versioned desired state after enrollment | MVP §15 L1027 |
| No private console endpoint; no polling of the storage database | MVP §15 L1029; ADMIN §1 L15 |
| Console download/verify/fanout; outbound card-initiated channel; resume by digest/offset | MVP §15 L1033; DIST §4 L107-L123 |
| Distinct states; distribution cannot activate; no new core registry client; M1 headless | MVP §15 L1035 |
| Pinned upgrades, no silent latest; rolling one node at a time | MVP §15 L1079-L1081 |
| Enrollment/removal in privileged audit | MVP §16 L1091 |
| Replacement card trust only from fresh admission | MVP §17 L1202 |
| Flood and enrollment budget tests; dev environment test; package/enrollment test | MVP §18 L1340, L1350, L1362; CHECK §H2 L64-L66 |
| Zero-plugin host; offline bundle is not installation; floors retained | MVP §20 L1418-L1420; ADMIN §1.1 L21 |
| PDK emulates production console contracts; development transport authenticated | MVP §20 L1532-L1536 |
| DEV-0/DEV-1 results; M0 freezes enrollment contract; M1 delivers headless console | MVP §21 L1560-L1566; PDE §7 L145-L151 |
| Requirement coverage rows | MVP §22 L1607, L1609, L1672, L1674 |
| Decisions: console delivery, one contract, PDK debugging, no relay | MVP §23 L1744-L1756 |
| Zero-plugin host functions incl. console registration and core upgrade | ADMIN §1.1 L25-L38 |
| Bootstrap/claim credentials limited | ADMIN §1.1 L34, L46 |
| Console registration table (claims, bindings, authorizations, registered devices, channel, jobs) | ADMIN §1.3 L58-L66 |
| `/nv-dev-core` scoped approval | ADMIN §1.3 L70; DIST §3 L92-L94; PDE §4 L99 |
| Production download/stream; card applies its own policy | ADMIN §1.3 L72 |
| Channel/authorization/artifact availability separate; disconnect rules; offline upload | ADMIN §1.3 L74 |
| Desired vs effective reporting; incomplete rollout visible | ADMIN §3 L103 |
| Console import via `S/plugin-packages`; write-only source credentials; not a URL fetcher | ADMIN §5.2 L198 |
| Upload session contract; completion = staging; epoch binding | ADMIN §5.2 L200-L202 |
| Evidence 6 and 10 | ADMIN §8 L254, L259 |
| Enrollment-claim verbs at cluster scope; CP-023 cluster rollout | ADMIN §9.3 L295, L305 |
| PDK as production console framework; not a competing key | ADMIN §9.5 L328-L330 |
| `/dev/v1` multiplexed over the channel | ADMIN §9.5 L338; PDE §4 L78; COV §5 L136 |
| Drift check against undocumented calls | ADMIN §10 L374 |
| Bundle bindings; digest vs signature vs provenance; no re-signing by console | DIST §2 L27-L41 |
| Console stores associations and rollout records only; built-in host bounded | DIST §6 L144-L155 |
| Deployment vs installation vs activation table; rolling groups; no rollback | DIST §5 L127-L140 |
| Console-scoped vs card-scoped routes; shared prefix | DIST §6 L146-L149 |
| Same channel for development; development extensions only in mode | PDE §1 L15; PDE §4 L72-L91 |
| Five separate PDK states; registration ≠ development mode | PDE §2 L31 |
| Identity preserved across workspace reset | PDE §2 L37 |
| Development recorded statuses | PDE §3 L62; DIST §2.1 L53 |
| Session pins; one-time session grant; dead console ≠ other target | PDE §4 L76 |
| Restart ambiguity; no duplicate ambiguous operations | PDE §5 L113-L119 |
| Acceptance: bootstrap, registration, unsigned path, outage, re-entry | PDE §8 L161-L168 |
| Marketplace never receives S3 requests or plaintext | MKT §3 L109 |
| Public code cache only; no customer state reuse | MKT §4 L157; MVP §6 L490 |
| No silent `latest`; pinned release installs | MKT §4 L165; MKT §13 L640 |
| Card verifies publisher/build/ABI before staging; no recompilation | MKT §5 L182 |
| No console JavaScript from packages | MKT §9 L304, L322 |
| Private/offline package APIs in M1; public publication M4 | MKT §9 L338; MKT §13 L648 |
| PDK on real card, same channel; local-only enablement | MKT §11 L513-L547 |
| OCI/ORAS by digest, mirrors, offline export/import; enrollment CLI | MKT §13 L628 |
| Signer identity, builder, revocation metadata | MKT §13 L661 |
| Offline bundle freshness and maximum age | MKT §13 L667 |
| Separate marketplace, license and KMS roots | MKT §13 L669 |
| Deploy ahead of activation; card residency confers no entitlement | MKT §16 L712 |
| Restore reports missing packages; no old version retention | MKT §16 L718 |
| Acceptance 32 | MKT §17 L772 |
| Console/CLI cannot be the sole caller | CPD intro L7; MKT intro L7 |
| PDK uses the same console channel | CPD intro L11, L25-L27 |
| Console downloads and transfers to CLI-registered cards; registration grants no tenant authority | CPD §2 L74 |
| M1 distribution acceptance | CPD §6 L253-L259 |
| Descriptor pinned in the artifact; production console delivers through distribution contract | PCFG §1 L13; PCFG §3 L81 |
| Effective descriptors private, scoped cache keys | PCFG §3 L83 |
| PDK single registered controller; mode local-only; reconcile after reconnect | PCFG §7 L197-L199 |
| API-B03, API-P06, API-P07, API-P14 rows and acceptance | COV §2 L35; COV §5 L136-L148 |
| Console registration is not customer approval; console gets no plaintext/keys | CONF §15.1 L619 |
| Development mode excluded from confidential profile | CONF §15.1 L621 |
| Card claiming authenticates enrollment, not data trust | CONF §12 L421 |
| No arbitrary vendor API through the console; matrix rows need evidence | NVI §3 L138; NVI §6 L166 |
| Integrate with an existing DPF/fleet owner; planned updates use drain, quorum checks, fencing and post-update admission | MVP §3 L212; NVI §2 NVI-04 L43 |
| Core installation never flashes a BFB or reconfigures the NIC | NVI §2 NVI-11 L85 |
| Desired state contents; topology tags accepted at enrollment, later updates audited | MVP §15 L1027; MVP §11 L776; MVP §16 L1091 |
| One enrollment/configuration workflow selects LB/storage/KMS roles | MVP §3 L218 |
| Profile identity, claim coverage and capability negotiation exposed in enrollment from M1 | MVP §4 L345 |
| Plugin-change warning returned by console/API/CLI, no confirmation step | MVP §20 L1454; MVP §18 L1337; MKT §17 L751; CPD §1 L57 |
| Signer identity, provenance and freshness are separate required checks | MKT §2 L65-L66; MKT §13 L661 |
| Available or uploaded artifacts are not installations | MKT §3 L82; MKT §9 L296; CPD §1 L47; ADMIN §1.1 L21; MVP §20 L1418 |
| Private/offline install without marketplace account | MKT §9 L298; MVP §4 L314 |
| Compromised package suspended without erasing desired configuration | MKT §13 L665 |
| Record actual algorithms of certificates and signatures | MKT §14 L685 |
| Customer approval of measurements; no alternative owner policy from enrollment; console sees only what its role may decrypt | CONF §5.6 L247; CONF §5.7 L270; CONF §12 L425 |
| Purchase/payment cannot create code admission | COV §7 L196 |
| Kernel grants and audit mandatory regardless of console availability | CPD §4 L160 |
| Initial bootstrap credential grants installation/host administration only | COV §3 L79 |
| Run preconditions check enrolled card/mode generation and loaded digest | PDE §6 L133 |
| Numbers are proposed acceptance criteria; BlueField must own or access its disks | MVP §1 L48, L50 |
| Console name `nv-stx-console`, verifier name `nv-stx-verifier` | [PROPOSED] decision "named by product owner 31 Oct 2026" (brief §1a) |
| (0.5) A transfer in progress never blocks a revocation or an unregister, and a cancelled transfer never activates a binding (§3.5.2, INV-CON-55) | ADMIN §1.3 L74; DIST §3 L96; lane nv-stx3's review of #687 (SEAM-13 0.30, issuecomment-6649513661, notes 3-4); XO assignment of SEAM-23 0.5, 5 November 2026 |
| (0.6) A new binding's generation is reserved by the card (floor + 1) and only accepted by the console; `ConsoleBinding` bounds are clamped and stored in a capped map with settled entries; renewal and rotation read the feed (§3.4.1-§3.4.4, §3.5.1, §3.6.1-§3.6.4, §3.7.1, §3.7.2, OD-CON-29, CT-CON-56) | MVP §15 L1023 (the credential bound to the card key, console and request); ADMIN §1.3 L68 (rebinding only by transfer or local recovery; floors never reset), L74 (revocation works offline); MVP §3 L278 (known revocation stops new grants); SEAM-13 0.32 §3.16 "The `ConsoleBinding` subject" (co-decided with nv-stx7, 5 November 2026); the XO's ruling (a) and A1 ruling, 5 November 2026 |

## Changelog

<!-- nv-stx:seam-changelog begin (generated: add a fragment under PLANS/architecture/seams/changelog/SEAM-23/, then the train's stamp PR runs `cargo xtask seam-stamp`; never edit this block) -->
| Version | Date | Change |
|---|---|---|
| 0.1 | 31 October 2026 | Initial draft for the M0 freeze: console roles and identity, device-authorization ceremony, card binding journal payloads, action groups, credential lifecycle, transfer/unregister, `nvcc/1` channel framing, HELLO and envelopes, card-side authorization, flow control and reconnect, console registry, import and cache, resumable transfer, deployment jobs and per-card rollout state machine, core upgrade delivery, PDK role and sessions, reconciliation, console route catalogue, CLI surfaces, console store, audit kinds, tunables, 48 invariants, 48 conformance tests, 23 open decisions. Same-day adversarial verification pass: citations re-checked and non-standard tags normalized; fixed the `dev`-group registration contradiction, the enrollment cancellation-by-`node_id` availability flaw, the missing `prior_binding` for transfers and the unstated role/network-config delegation; added MVP §15 L1027 desired-state carrier mapping, plugin-change warning in jobs, one-node-at-a-time active-role updates, DPF/fleet-owner coexistence, trust-freshness gate and console-store restore rule, receipt replay/rollback rule, development-epoch naming note, delivery pipeline (§1.5), honest fsp01 stage table; INV-CON-49..54, CT-CON-49..54, OD-CON-24..28 appended |
| 0.1 | 31 October 2026 | Cross-seam audit fixes: `PackageSourceId` 0x00C4 prefix `ps`→`po` as recorded in the SEAM-02 registry (`ps` is SEAM-16 0x004B `ProviderSelectionId`) in §3.3, §3.16.1, §3.24 and §11; §3.3 card-side IDs aligned with SEAM-02 (`UploadId` `ul` replaced by SEAM-16 `PackageUploadId` `pu` 0x004E, also in `DeviceRollout.upload_id`; `DebugGrantId` `dg`→`db` 0x001E; `UpgradeId` `ug` 0x001C kept, superseded by the cross-seam reconciliation below: core upgrades use `OperationId`); OD-CON-19 now cites the SEAM-02 CON range `0x00C0-0x00CF` with tag `po`; §3.12 check 8 and §3.11.1 key 14 use `development_epoch` (OD-CON-24); §2 row and header note for `nv-stx-updater`, the card-side executor of core upgrades (SEAM-19 §3.6, ADMIN §1.1 L38) |
| 0.1 | 31 October 2026 | Cross-seam reconciliation: core upgrades identified by `upgrade_id: OperationId` (`op`, 0x0017) in §3.3, §3.13 event 6, §3.19, §11 and OD-CON-19, with `UpgradeId` `ug` 0x001C dropped (SEAM-17 OD-MGT-18, SEAM-19 §3.18); `DevelopmentEpoch` typed as SEAM-02 `Generation` (`NonZeroU64`, 1 = never entered) and generation types cited to SEAM-02 §3.8 (§3.3, OD-CON-24); `ADM_SLOWDOWN` replaced by kind `overloaded` (`ADM_OVERLOADED`) and per-code HTTP overrides declared in §6.1; `auth` added to the SEAM-01 console linkage (§3.2); `con.channel.session` never sampled and `S/audit` `page_size` 1..=500 (SEAM-18); `--endpoint` global flag in §3.23 (SEAM-17 §3.24.1); OCI layout and media types taken from SEAM-19 §3.14 (§3.16.2, OD-CON-26); §3.26 tunables use SEAM-13 key names and SEAM-19 unit suffixes, with the references renamed; `DevBinding` cited to SEAM-17 §3.18.4 and `node.console-delegate` called a role (§3.11.1, §3.12); console permissions renamed to `console:` plane `ActionId`s with requested SEAM-14 role presets (§3.4, §3.18.1, §3.22); device-management CA also signs `EnrollmentGrant` (§3.1); pending claim tied to SEAM-19 `0x8023` and `IdentityFloors` `0x8013` added to the enrollment batch (§3.4, header, §11, §13); console `authority_scope` wire value tagged [PROPOSED] (§1.4, §3.22); INV-CON-49 and INV-CON-53 (with §3.24 and §6.2) [ARCH]/[PROPOSED] tags split to match MVP §15 L1081, DIST §5 L138 and MKT §13 L667 |
| 0.1 | 31 October 2026 | Cross-seam convergence round 1: (1) `ArtifactDigest` in `nv-stx-console-proto` comes from `nv-stx-types` (SEAM-02 §3.7b; SEAM-19 semantics), with no `nv-stx-package` edge; text form `"sha256:"` + 64 lowercase hex (§3.16); §11 SEAM-02 and SEAM-19 rows updated. (2) §3.8 TLS row names SEAM-12 policy `tls.console` and SEAM-13 profile `console-tls-v1` (SEAM-13 §3.13.1). (3) Console registration aligned with SEAM-17 §3.17.2. The node route is `POST /v1/system/console-bindings` {console_url, expected_trust, requested_groups, channel_enabled} + `Idempotency-Key`, not `POST /v1/system/enrollment-claims` {kind: console_pairing, pin, allow} (§3.4.1, §3.23). The pending `0x8021` binding is journaled with the `console_pairing` claim at create, and its post-redeem keys are optional while pending (§3.5.1). Pending → Removed on cancel, deny, expiry or unreachable console (§3.5.2, §6.2). (4) Cross-seam adjudication (no ID renumbered): §3.3 states the kinds the console draws itself under SEAM-02 OD-DM-17: the CON range, `RequestId`, `OperationId`, `DevSessionId` (PDK role) and `EnrollmentGrantId`. `DevSessionId` is no longer called card-side (§3.3, OD-CON-19); §11 SEAM-02 row aligned |
| 0.1 | 31 October 2026 | Cross-seam convergence round 2: guarding skill INV-CON-07 checklist item aligned with the pending-first flow already fixed here (§3.4.1, §3.5.1, §3.5.2; SEAM-17 §3.17.2-§3.17.3): `POST /v1/system/console-bindings` journals `0x8021` `pending` with its `console_pairing` `0x8023` claim, and redeem moves that same record to `active` with `0x8020` + `IdentityFloors` `0x8013` + audit in one `fdatasync`ed batch, never a second `0x8021`; no seam text, ID or OD changed |
| 0.1 | 31 October 2026 | 31 October 2026: operator decisions D1-D23 recorded; §9 M0 row amended to the M0 plan's reading (operator decision, 31 October 2026 (D17)): "Prototype console + agent channel round trip" now reads that a stub console-to-card round trip with proto-crate test tooling (WP-M0-08 task 8) satisfies the M0 freeze, and the real console slice is DEV-0 WP-D0-10, extended by DEV-1 WP-D1-01/-02; the M0 "Provable on the single fsp01 BF3" cell now names the console and card stubs for the M0 round trip and leaves `console register` against the real console and real-agent channel measurements to the DEV-0 increment. Guarding skill §9 stage notes updated to match. Version stays 0.1 (pre-freeze draft); no OD-CON closed or changed; no M0 §11 recommendation is routed to this seam; no ID added, renumbered or removed |
| 0.1 | 1 November 2026 | D25-D29 sweep (lane nv-stx, doc owner): §9 fsp01 facts name the D26 pin (firmware 32.50.1002, BFB `bf-bundle-3.5.0-89_26.07_ubuntu-24.04_prod`, DOCA 3.5.0098, Ubuntu 24.04.4, kernel 6.8.0-1030-bluefield, glibc 2.39); the thermal row and the M3 soak cell follow D25 (`card-guard` heartbeat, throttle-signal pull-back; the 30-minute quiescent and 24-hour drift runs are in scope on fsp01); BFB/firmware changes follow D26; console job deadlines unchanged; version unchanged (editorial, no contract change) |
| 0.2 | 1 November 2026 | WP-M0-08 Gate A pass, console-enrollment half (lane nv-stx3, split agreed with lane nv-stx as owner; M0 stage plan Gate A table, D20): 17 ODs closed, each row keeping its default text. OD-CON-01 (a) (one active replica, local `NVJ1` journal behind `ConsoleStore`, never the storage TiKV/PD); OD-CON-02 (a) (h2 full-duplex POST; `transport.pull` and `transport.direct` as feature bits only); OD-CON-03 (a) (deterministic CBOR); OD-CON-04 (a) (RFC 8628 pattern with `/redeem`); OD-CON-05 (a), the same answer as SEAM-17 OD-MGT-31 (a) (#196) and SEAM-14 OD-AUZ-18 (#206); OD-CON-06 §3.18.2, the same answer as SEAM-17 OD-MGT-33 (a) (#196); OD-CON-07 (adopt `nv-stx-console`, aarch64 Linux, consistent with SEAM-01 OD-WS-09 (a)); OD-CON-11 (a) (local re-authorization, no grace renewal); OD-CON-15 (SEAM-13 §3.6 rule 7 shape, never a wildcard); OD-CON-17 (20 GiB cache / 2 GiB artifact as the interim default, which DEV-0 code tags and WP-M0-20 revises from measurement); OD-CON-18, the same answer as SEAM-17 OD-MGT-03 (a) (#196); OD-CON-19 (b), as SEAM-02 OD-DM-20 records (SEAM-02 0.5); OD-CON-20 (the edges, already in `layers.toml`); OD-CON-21, the pointer to SEAM-17 OD-MGT-05 (a) (#196); OD-CON-22 (require trusted time; the DEV-0 step sets the card clock from the host); OD-CON-24 (a) (one field `development_epoch`; PDE prose terms map to it and no alias field exists, consistent with SEAM-19 OD-DEP-12); OD-CON-25 (a) (production consoles never serve `/dev/v1`). The SEAM-13 partners OD-ID-09, -10 and -11, SEAM-01 OD-WS-09 and SEAM-19 OD-DEP-12 carry the same answers as their recommended defaults and close in their own seams' passes. None departs from its default, so no blocking WP reruns. No INV, CT or OD added, renumbered or retired. `SEAM_VERSION` 0.2 in `nv-stx-console-proto` and the catalogue; SEAM-23 has no schema files yet, so no schema header moves |
| 0.3 | 1 November 2026 | Correction of an error in 0.2 (lane nv-stx3; confirmed by lane nv-stx as SEAM-19 and SEAM-01 owner). 0.2 (#211) closed OD-CON-07 "as recommended" with aarch64 Linux for the production console. Operator decision, 1 November 2026 (D29 (4), DEV-4 Q12) had already decided x86_64 Linux on the off-card `mgmt-host`, which differs from that default. OD-CON-07 is now "Closed by operator decision (D29 (4))", with its default text kept, and the §3 roles table "Typical host" row follows it. SEAM-19 OD-DEP-16 records the same decision in its Gate A pass; SEAM-01 OD-WS-09's console half closes by D29 (4) in SEAM-01's own pass (the verifier half stays aarch64 on admitted BlueField). No INV, CT or OD added, renumbered or retired; open/closed counts unchanged. `SEAM_VERSION` 0.3 in `nv-stx-console-proto` and the catalogue |
| 0.4 | 1 November 2026 | WP-M0-08 Gate A, the remaining M0 console ODs (lane nv-stx3, agreed with lane nv-stx as owner; MASTER_PLAN spec §9.2.13 task 9). Six ODs closed at their recorded defaults, each row keeping its default text: OD-CON-08 (a) (no new offline-bundle container; the `.nvx` container is SEAM-19 OD-DEP-07's); OD-CON-09 (`S/package-sources` with write-only credential references); OD-CON-10 (a) (node-authority desired state only, with receipts that execute nothing; cluster desired state stays with the cluster authority, as SEAM-11 and SEAM-24 already assume); OD-CON-12 (a) (`nv-stxctl --authority console`, as SEAM-17 §3.24 already states); OD-CON-14 (a) (group 8 opt-in, default off; SEAM-17 L1791 already carries the reconciled wording, so SEAM-17 is not edited); OD-CON-26 (a), the recorded default only: the qualification of registry auth schemes and products against the selected registries stays an M0 verification obligation. Still open: OD-CON-13, -16, -23 and -28 (M1) and OD-CON-27 (M3). No INV, CT or OD added, renumbered or retired. `SEAM_VERSION` 0.4 in `nv-stx-console-proto` and the catalogue; SEAM-23 has no schema files yet, so no schema header moves |
| 0.5 | 5 November 2026 | The exits from `Transferring` (lane nv-stx3, SEAM-23 owner; the XO's number 0.5 of 5 November 2026; from lane nv-stx3's review of #687, SEAM-13 0.30, issuecomment-6649513661, notes 3-4). Text only. §3.5.2's diagram had no exit from `Transferring` except abort or expiry and the transfer's own completion, so no binding mid-transfer could be revoked or unregistered at any tier. Changes: §3.5.2 gains `Transferring → Revoked` (credential revoked locally by the node administrator, or by the console through the card's named handler `con.binding.console_revoked`, which is the "card-side revoke" of the `Active → Revoked` edge) and `Transferring → Removed` (local unregister). It also gains the paragraph "Leaving `Transferring`": either exit cancels the pending transfer in the same batch (fail-safe: a §3.7.2 transfer was started by the console being revoked). A transfer completes only if, at commit, its old binding is still `Transferring` and its claim still pending, so a late redeem never activates a binding. Console B's pending authorization is cancelled where reachable, and otherwise expires. A discarded `ta_id` is never accepted again. §3.5.1 gives that guard its home: the `0x8023` kind-2 `transfer` body (this seam's, CDDL with the binding code) holds the claim state, the old binding and, for an offer, the `ta_id` and `not_after`, and is kept until at least `not_after` + 24 h, so the guard outlives the authorization, a re-authorization included. If the completion commits first, a later revoke of the old binding changes nothing and a later `DELETE` moves it `Revoked → Removed`. Floors are kept. The audit record carries the cancelled claim and `ta_id`. The `transfer` claim's cancellation in these batches is Recovery-class (SEAM-23's claim kind, SEAM-17 §3.17.1), and the two exits are requested as SEAM-13 §3.3 item 8 `Recovery` rows (SEAM-13 0.31). This change lands with 0.31 or after it, because until then SEAM-13's per-operation mapping rule would make the revoke route ordinary. §3.6.2: the card's own `0x8021` → `Revoked` on a console-initiated revocation, written by one named handler, only inside a pinned session whose `credential_generation` is the binding's current one, with the floor at that generation (other `SESSION_ERROR` codes, transport loss and `GOAWAY` change nothing). `con.binding.released` gains a body `{1: reason}` (§3.13: 1 `transferred`, 2 `revoked`, 3 `removed`; the local revoke and §3.7.1 completion name theirs, and the §3.7.3 unregister now sends it too, which it did not before), and the console sets `registration_state` from it, because the same notice also ends a completed transfer. A card-reported `removed` gives `Revoked`, never the `Removed` tombstone (only the console's own `DELETE` creates that), and §3.4.3 gains one row: a `Revoked` or `Transferred` record is approved as a `Registered` one (the `MK` check and the generation alike; 0.5 changes no generation rule), except that a re-authorization of a `Transferred` record's binding is refused, and it is never treated as a tombstone. The console derives the claim kind from `prior_binding`, and the different-`MK` recovery requirement applies to every claim kind, a `transfer` included. Binding-generation arithmetic across consoles (a transfer back to, or a re-registration at, a console that holds a record for the node; per-console generations against SEAM-13's floor and feed subject; SEAM-17 kind 2's `old + 1`) is opened as OD-CON-29: decide by DEV-0, before WP-D0-10's binding code, with SEAM-13 and SEAM-17. Its recommended default is (a), the XO's ruling of 5 November 2026: every new binding a console issues takes max(record, `prior_binding`) + 1, and the card checks only a transfer's increase. Until then, a `prior_binding` that names this console when the console holds no record for the node other than a `Removed` tombstone is `CON_OWNER_CONFLICT`. The console-revocation handler acts only on the session's own binding (HELLO key 6) while it is `Active` or `Transferring`, and CT-CON-55 covers the HELLO-refusal trigger and an old binding's late notice. A notice for an older generation of the same binding (the renewal overlap) writes nothing and sends the channel to `Backoff` (one new edge in the channel diagram), so the reconnect at the current generation is refused and the handler acts. An abort or expiry commits under the same precondition as the exits. The exit batch carries no record of another operation: a local transfer's own SEAM-17 operation is ended as cancelled in a later batch of its own, within SEAM-13 §3.3 item 8's batch rule. §13 item 5 points at it. On any reason the console revokes every credential generation it issued for the binding. It enters `Transferring` only from `Registered` and leaves it only back to `Registered` (own authorization expired or denied, or the card's `BindingNotice`, which 0.5 extends to a transfer abort). An unknown reason changes nothing and is audited as `con.channel.rejected`. §3.7.2 step 2 also refuses an authorization past `not_after` or more than 3600 s plus SEAM-13's `identity.max_clock_skew_s` ahead. §3.7.1 and §3.7.2 point at the new rule (§3.7.2 step 2 refuses a held `ta_id`). §3.25's `con.binding.*` details row gains the claim and `ta_id`. INV-CON-55, CT-CON-55 (unit + real-card, owed with the binding code, DEV-0 WP-D0-10: both exits from a local transfer and from an offer, both race orders, the held and replayed `ta_id` including after re-authorization, other session errors and a stale generation, the console-side `registration_state` both ways). §11 (SEAM-13 and SEAM-17 rows; SEAM-17 needs no text change: its routes carry no state precondition), §12 OD-CON-29 (with its registry section 9 row and its open-decision schedule row), §13 item 5, §14. No code, schema, error code or derived region changes |
| 0.6 | 5 November 2026 | OD-CON-29 closed in draft: the card-reserved binding generation (lane nv-stx3, SEAM-23 owner; the XO's number 0.6 of 5 November 2026; co-decided with nv-stx7, the SEAM-13 owner, whose half is SEAM-13 0.32 §3.16 "The `ConsoleBinding` subject", rules 1-3, cited and never restated; stacked on #707, SEAM-13 0.32; with SEAM-17 0.20 and SEAM-20 0.28). **The decision:** the card names a new binding's generation, its console-binding floor + 1, and the console accepts exactly that or refuses with `CON_OWNER_CONFLICT`; the console never picks one. This is option (c)'s shape: the XO's (a) (max(record, `prior_binding`) + 1), superseded by the A1 ruling into the card-reserved form. **§3.4.1:** the reservation is made before the pending batch and rides it (durable before the create leaves the card); before that batch the local route refuses synchronously, in order, with nothing journalled or sent: `DM_GENERATION_OVERFLOW` (floor = `u64::MAX`, SEAM-02), `ID_REVOCATION_FEED_STALE` (after a restart, before the first verified feed snapshot, unless the card has no feed) and the new `CON_CLAMP_MAP_FULL`. **§3.4.2:** a new `binding_floor` request field, stored with the reservation and carried unchanged by every send; the `csr_der_b64` extension digest becomes SHA-256(`"nv-stx/con/enroll-request/v1"` ‖ 0x00 ‖ `request_nonce` ‖ be64(`binding_floor`)), a mismatch `ID_KEY_POSSESSION_FAILED`; g = `binding_floor` + 1 is derived, with no generation field; the 201 echoes `binding_generation`; the console's conflict rule (a sent `binding_floor` = `u64::MAX` is `CON_OWNER_CONFLICT` there, never the server-fault `DM_GENERATION_OVERFLOW`, which stays the card's local answer) and its supersede of its own unredeemed reservation under conditions (a)-(d), stated as console hygiene that no card-side safety property depends on; the crash window rewritten for a reservation that is journalled before it is sent; `prior_binding` no longer gives `prior + 1`. **§3.4.3:** the approval rows and the claim-kind derivation follow the reservation; a `prior_binding` naming this console with no record or only a tombstone stays `CON_OWNER_CONFLICT`, permanently. **§3.4.4:** the card activates a new binding only at exactly its stored g while g is still its floor (a superseded pending record, a foreign g, and a credential leaf whose SAN `/binding/` segment is not g are refused alone with `CON_OWNER_CONFLICT`); a re-authorization follows SEAM-13 rule 2. **§3.5.1:** keys 6 (the reservation, now in pending records), 22 `binding_floor` and 23 `revocation-clamps`, a deterministic-CBOR map (`id`, `subject`) → (signed bound, clamp) capped at 64 entries (a reservation is refused with `CON_CLAMP_MAP_FULL` when the map it must write would hold more than 64 entries after settled entries are pruned; a map of exactly 64 that it does not grow succeeds), a pending frame at most 5,918 bytes with a full map and a 2,048-byte `console_url`, an active frame about 4.2 KiB; the presence rules rewritten; "A pending record sets no SEAM-13 floor" replaced by the counting rule (every `0x8021` counts, a removed pending record keeps its g); keys 22 and 23 only on reservation (`pending`) frames, so no-op and real revokes carry no map change (nv-stx's #707 LOW-B), and any compaction or fold keeps the newest reservation frame verbatim and never removes a reservation frame otherwise; re-clamping at a higher floor fails closed, not open, and the frame is kept because of SEAM-13's fold consent (b) and (c), restated; the authoritative map is key 23 of the newest reservation frame; g_min over pending, active, transferring and revoked records; settled entries (signed bound ≤ g_min), an exception to SEAM-13 rule 3's durability sentence co-decided under OD-CON-29, with the monotonicity argument and statements (1)-(3); the relief (unregister stale `Revoked` bindings) and the residual; `payload_version` stays 1 because no `0x8021` writer exists yet (WP-D0-10, `schemas/records/con/` absent). **§3.5.2:** "(no floor set)" becomes "keeps its generation in the floor"; the diagram gains the defence edge Revoked → Revoked (§3.7.1). **§3.6.1 and §3.6.4:** renewal and continuity rotation run SEAM-13 rule 2's feed check before journalling (`ID_FLOOR_ROLLBACK`, `ID_REVOCATION_FEED_STALE`, proceeds with no feed); this closes the point SEAM-13 0.32 left open with this seam. **§3.6.2:** the mirror rule (a new `id`, or a strictly higher signed bound, never folded); `con.binding.console_revoked` is an operation name, not an audit kind. **§3.6.3:** a feed-covered binding is not re-authorizable; a local or console revoke stays re-authorizable. **§3.7.1, §3.7.2:** the completing batch sets the old binding's `revoked_credential_floor` (key 21), and Revoked → Revoked is listed as a defence transition (local revoke only, raises key 21 to the binding's own `credential_generation`, at most once; nv-stx's LOW-A on #707); a transfer reserves like a pairing; a `TransferAuthorization` names A's active generation; B's pending record keeps counting after expiry or denial. **§3.3, §6.2:** the generation row and two failure rows follow. **§3.25:** `con.enrollment.superseded`; a no-op revoke or unregister records one J1 AuditOnly event with detail `unchanged = true` (none at the recovery floor, and a failed audit write does not change the answer). **§6.1:** `CON_CLAMP_MAP_FULL`, ordinal 33 (`resource_exhausted`, `after_change`), registered in `schemas/errors/con.v1.toml` with its golden fixture line `0x17000021` and the counts in `nv-stx-errors` (SEAM-20 0.28); `generated/con.rs` is regenerated by `cargo xtask codegen`. **§10:** CT-CON-56 (unit, card and console halves, owed with WP-D0-10), with the cap rows DENY 64 stored entries, none settled, plus one new refuses with exactly `CON_CLAMP_MAP_FULL`, PRESERVE below the cap (63 plus one) and at the boundary (64 stored, none settled, no new entry) a reservation succeeds, a mutant on the cap and one refusing exactly 64, and the console DENY of a sent `binding_floor` = `u64::MAX` as `CON_OWNER_CONFLICT`. **§11** SEAM-02, -13, -17, -18, -19 and -20 rows; **§12** OD-CON-29 closed in draft with six residuals (an entry covering a then-held generation; the unclamped verifier mirror; journal growth up to about 5.8 KiB per create while SEAM-19 keeps every `0x8021` (no fold runs; the t3c-2 plan for SEAM-19 0.44, when it lands, keeps `0x8021` outside its fold list), against the host-journal state budget; 64 hostile revocations blocking re-pairing; an activation a later raise covers; a feed outage longer than the credential's lifetime ending console management), with its registry section 9 row and its open-decision schedule row; **§13** item 5; **§14** one row. No INV added; CT-CON-56 added |
| 1.0 | 6 November 2026 | M0 freeze (operator decision 7b.2, 6 November 2026; WP-M0-23; `PLANS/implementation/M0-FREEZE-D20-BATCH.md`): the document as on main is the frozen 1.0 contract. The 0 open decide-by-M0 ODs of §12 take their recorded default as the interim contract (D20 batch, F51 form "Interim (M0 freeze, 6 November 2026): …"; the default text is unchanged). Header: schema paths not yet created move to the "Planned schemas" row; the Version and Status rows say frozen, no longer draft. No section, ID, code or default changed |
| 1.0 | 8 November 2026 | Lane nv-stx3's pilot rows of merged #1103, #1122, #1142, #1153, #1156, #1160, #1170, #1171, #1175, #1178, #1183, #1187 and #1196 (WP-D0-09 console binding, redeem and activation; S1.9 nvcc/1 channel and credential renewal): §3.4.1-§3.4.4 (register, claim seal, console pin, deny, redeem and poll rules), §3.5.1 (journal payloads), §3.6.1 (renewal), §3.8 (channel transport rules), §3.9.1, §3.9.3, §3.10.1 and §3.10.3 (frame and HELLO body rules), §3.11 and §3.11.1 (envelope codec), §3.14.6 (limits map), §3.25 (audit kinds), §5 and §10. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 8 November 2026 | #1227 (lane nv-stx4): §3.19 "Bootstrap record" and §3.24, console store family 0xC00A `core_bootstrap` (insert by (ds, seq), PDK role only; the SSH host-key fingerprint, account, installed core package, verification, actor and receipt time; never a credential). Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 9 November 2026 | Merged #1229 (WP-D1-01 task 4, lane nv-stx4): §3.4.5 records `S/enrollment-grants` as built (create bounds 1..=16 fingerprints, 1..=8 action groups, `ttl_s` 1..=86 400; the 201's one-time standard-base64 COSE_Sign1; the view and its derived `expired` state; revoke idempotent on a revoked grant, `CON_AUTHORIZATION_CONSUMED` on a consumed one; unrestricted session not under `must_change`, else `AUZ_DENIED`), consumption at create (found by the SHA-256 of the presented bytes; grant ∩ requested, `approved_by` the issuer, consumed in the same batch; a mismatch stays pending and is audited with the nearest CON code), and §3.24 records family `0xC00B` `enrollment_grant` (JSON, upsert by `eg`, the digest and never the bytes, expiry never written). The audit kinds' rows are SEAM-18's (C1a). Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 9 November 2026 | Merged #1242 (WP-D1-01 C3) and #1244 (T5b), lane nv-stx4: §3.12 check 4's stream and `seq` half is a protocol check (`SESSION_ERROR(ERR_MALFORMED_MESSAGE)`, then close), the RESPONSE refusal `CON_REPLAY_REJECTED` covers only a repeated `request_id`, and check 7 exempts `con.delegation.update`; §3.13 records that operation's request and answer bodies (keys 1-2), the card's one-batch apply with `con.delegation.updated` (0x000B0004), the exact-replay rule and `CON_BINDING_STALE` otherwise; §3.15.1 records the registered-device PATCH of `delegated_actions` (within `requested_actions`, one pending change, `pending_delegation` in the view, 200 / relayed refusal / 202 pending, an ambiguous stale refusal keeps the change pending, a widening with no session is `CON_CHANNEL_DISCONNECTED`). Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 9 November 2026 | Merged #1296 (WP-D1-01 T6a, carried by #1316; lane nv-stx4; keys by SEAM-23 owner nv-stx3's ruling of 8 November 2026). §3.10.1: HELLO keys 12/13 come from the node's development-mode state, read before every attempt. §3.10.2: HELLO_ACK key 12 `features_enabled` = the card's offer ∩ the console's; absent means only `features_required`; an unoffered bit, a role mismatch or `channel.dev` on a non-`pdk` binding is `ERR_MALFORMED_MESSAGE`. §3.10.3: only a `pdk` console enables bit 4. §3.11.1: `DevBinding` keys 1-7, present exactly for named `dev.*` operations, unknown keys refused. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 9 November 2026 | Merged #1254 (WP-D1-01 C1a, lane nv-stx4), on main through #1316 (6685fa674); nv-stx3's rulings of 8 November 2026: §3.24 console store family `0xC00C` `audit`, the C1 stream: payload v2 = `index u64 ‖ prev [32] ‖ event` (one canonical SEAM-18 `AuditEvent` on C1, source `console_id`, index from 1 assigned at write, `prev` the SHA-256 of the previous payload, unsigned until anchored), written in the batch of the change before the answer; an out-of-chain record is refused before any write, and the open refuses a broken chain, a v2 frame of another family or a non-C1 payload; v1 (task 4's interim JSON) is read as legacy and refused through `transact`, with one exception on main: `change_admin` still writes `con.admin.role_changed` as a v1 frame outside the chain until SEAM-18 registers its C1 kind (owed `0x000B000E`). Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 9 November 2026 | Merged #1287 (WP-D1-01 T5, lane nv-stx4), on main through #1316 (6685fa674): §3.15.2 "As built", `GET`/`PUT /v1/system/registered-devices/{device_id}/desired-state`: the view `{node_id, revision, source, core?, staged, installations, node_config?, receipt?, desired_state_revision_seen?}`; `PUT` needs `If-Match: "r<revision>"` (428/412), replaces the whole document, refuses unknown fields (an installation's `config` until `ConfigDocRef` exists), at most 64 `staged` and 64 `installations`; a revoked or removed device is 409 `CON_CREDENTIAL_REVOKED`; the record and its C1 `con.desired_state.updated` (audit code 21) are one durable batch. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 10 November 2026 | §3.12 checks 6 and 8 as the card runs them for `dev.*` operations (#1313 T6c: `channel.dev` plus the binding's own `pdk` role from `0x8021` key 16; `DevBinding` target, generation, mode/epoch read per request, and deadline), with the node-route dev gate of #1648. §3.20.1: `D/start` session admission and the HELLO epoch fence as built (#1303 T6b, #1313); a mode change is fenced at the next HELLO, because no `ModeChanged` EVENT exists yet. Via combined B 6685fa674, lane nv-stx4. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 8 November 2026 | #1416 (WP-D3-29 task 5, lane nv-stx3, owner rulings D329g-R1..R8): the `S/device-groups` route row (create, rename and delete need `console:devices.admin`; list and get need `console:devices.read`; rename and delete take `If-Match`). §3.24 `device_group`: family `0xC011`, the record `{id (gp), name, revision, created_unix_ms, deleted}` (the view renders `created_at`), and `members` derived from the devices' `groups` and never stored. §3.15.1 `groups`: a device may name only a live group, and deleting a group that a device names is 409 `CON_TARGET_INELIGIBLE`. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 10 November 2026 | Daily docs 20261110, rows for merged code (owner nv-stx3). §3.7.3: the card's unregister as built (#1664, f65aba775): `Active`/`Revoked → Removed` in one teardown-class batch with `con.binding.removed`; `Pending`/`Transferring → Removed` not served yet (409, so INV-CON-55's `Transferring` exit is still owed); `con.binding.released` (reason `removed`), then `GOAWAY(CON_BINDING_STALE)` and a bounded close-wait, with the request racing the release refused; §3.25 the unregister form of `ConBindingRemoved` (fields 5-8, `cause` 0; the PR body's `consumed` stand-in is not what main writes; a named cause stays owed). §3.16: the card-direct `nv-stxctl plugins import-dir` (#1613, c7baa7276): bundle naming, the pre-connection refusals, pins then profile, the trust envelope not sent (`trust.applied=false`), exits 0/15/the upload's own. §3.12: `system.trust.get` is `channel_delegable` in `observe` and answered with the local route's body (#1678, f94ffd474). Clarified in place at 1.0 [PROPOSED] |
| 1.0 | 11 November 2026 | §3.25 "The console's C1 records as built" (#1710 folding #1709/#1721/#1727/#1734; nv-stx3's rulings as SEAM-23 owner, 9-10 November 2026): which enrollment, registry, job, development-session and store-recovery writes produce which SEAM-18 `con.*` C1 record; the enrollment refusals that write state (counted mismatch, the transition to Expired from the observing route); polls write no record and are counted by `nvstx_console_enrollment_polls_total{answer}`; `D/runs` writes no C1 record on main yet. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 11 November 2026 | §3.24 `0xC00C` payload v1: the `change_admin` exception is closed. Since #1710 (folding #1709) the console-administrator create and role change write `con.admin.role_changed` 0x000B000E as a C1 record in the administrator record's batch, so privilege changes are chained; the only v1 writers left are the interim `Rec::InterimAudit` frames of kinds not yet on C1 (trust-policy `PUT`, cache eviction, import). Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 13 November 2026 | Daily docs row for merged code (#2124, lane nv-stx, S4.26 slice 1). §3.16.3: a production console's upload and import precheck uses the stored `S/trust` policy (`precheck_trust`) and the console clock, and only while the policy is fresh (INV-CON-53). Stale or absent trust is refused at SEAM-19 step 10 with `CON_UNSIGNED_REJECTED`, and an unreadable store with `ERR_DEPENDENCY_UNAVAILABLE`. A PDK console prechecks in `Development` mode with no trust. The precheck stays non-authoritative (INV-CON-20). [PROPOSED] |
| 1.0 | 13 November 2026 | Daily docs rows for merged code. §3.16.4: `S/trust` takes a first policy or a changed `freshness` only with the trust-root-signed timestamp in `X-Nv-Stx-Trust-Timestamp` (#2158, F3 of #2150; INV-CON-53): verified against the stored roots (the new policy's own for the first), equal block, strictly greater sequence (`DEP_ROLLBACK_REFUSED`), `issued_at_s` at most 300 s ahead, else the field problem `freshness` with nothing written; `trust_synced_at` is the verified `issued_at_s`; `console trust set --timestamp`; the operator's M1 trust model applies to `S/trust`. C1 development sessions: run submits and cancels (ops 8 and 9, codes 71 and 72) and workspace resets and reseeds (ops 10 and 11, codes 89 and 90) write `con.dev_session.operation`. No ID or code changed; clarified in place at 1.0. [PROPOSED] |
| 1.0 | 20 November 2026 | Docs for OQ-D0-17 (B) slice 1 (#3336), with the L1 review on #3315. §3.18.1 `ServiceUpgrade`, recorded as built: (1) the console still refuses `third-party-runtime` at create, but the card's answer is no longer `unsupported_feature`: the card refuses every such plan at its SEAM-19 §3.19 step (2) quorum gate and does not roll one. (2) Active roles: the `data-service` text (affects active roles, `group_size` 1) stands. Added: a `native-dependency` job affects none, and as built only a core upgrade and a `data-service` service upgrade affect active roles (`services/nv-stx-console/src/api/jobs.rs:220`). No ID changed. [PROPOSED] |
| 1.0 | 20 November 2026 | Docs for OQ-D0-17 (B) slice 4, recorded as built. §3.18.1 `ServiceUpgrade`: `KINDS` gains `third-party-runtime` (`native-dependency`, `data-service`, `third-party-runtime`; `rollout/service_upgrade.rs:66`), so the console no longer refuses it at create. The job plans and starts it like a `data-service` and is done only on the card's `activated` record (the member rolled, ready and resumed). A card refusal such as `DEP_ROLL_QUORUM_UNSAFE`, which every plan on a 1 PD + 1 TiKV card gets, leaves the target `Failed` with that code. `affects_active_roles` includes a `third-party-runtime` service upgrade (`jobs.rs:222`), so its `group_size` is 1: a larger value, 2 for example, is `MGT_FIELD_INVALID` on `rollout.group_size`, not reduced, with nothing recorded. The job records `offline_safety: not_applicable`. This replaces slice 1's "refused at create" sentence and the "waits for the card" line. |
| 1.0 | 23 November 2026 | Daily docs 20261123, recorded as built (#3816, merge daecee81f4; `services/nv-stx-agent/src/mgmt/console_channel.rs`). §3.14.1: an agent RESPONSE waits on h2 `poll_capacity` and goes out in pieces of at most the granted capacity, never queued past the window. The console's `FrameReader` reassembles frames across DATA frames. The wait is bounded by the dead-console limit (3 × heartbeat, total time for the frame), after which the session closes `Close::Backpressure`, and while it waits the session loop handles no PING, release notice or renewal. Session frames and card REQUESTs keep the 16 KiB `OUTGOING_LIMIT` count. The h2 window sizes are unchanged. The backpressure WARN carries `f.frame_type`, `f.frame_len`, `f.capacity`, `f.queued` and `f.waited_ms`. The on-card trigger is a hypothesis until 26a run 4. [PROPOSED] |
<!-- nv-stx:seam-changelog end -->
