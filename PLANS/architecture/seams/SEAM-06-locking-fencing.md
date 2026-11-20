# SEAM-06 Global writer locks, Object Lock/retention and fencing

| Field | Value |
|---|---|
| Seam ID / slug / code | SEAM-06 / locking-fencing / LK |
| Version | 1.0 (frozen at M0, 6 November 2026, D20 batch) |
| Status | Frozen at 1.0 (M0, 6 November 2026, D20 batch): [ARCH] items are architecture decisions; [PROPOSED] items are the frozen contract; a decision not yet taken carries its Interim default (§12) |
| Date | 3 November 2026 |
| Guarding skill | `.claude/skills/nv-stx-seam-locking-fencing/SKILL.md` |
| nv-stx services and tools involved | **nv-stx-storage** (kernel enforcement point: publication guard, protection guard, orphan sweeper, trusted-time evaluator); **nv-stx-lb** (checks the plaintext header of the sealed lock token, forwards the token, holds no lock state and no lock-token key; runs a `time::Evaluator` that serves trusted time to CP-021, including on ingress-only nodes, §3.15.1); **nv-stx-agent** with its built-in management host (serves `N/writer-locks`, lock-policy, `S/time-*` and restore-promotion routes; seals and opens lock tokens with the namespace `lock-token` ring, §3.8; node agent supervises the `nv-stx-provider@nvi-NN-*` process that runs the `ClockQualitySource` adapter and forwards its observations, §3.15.1); **nv-stx-kms** (refuses destruction of key versions that retained data needs; follows the lease-timing rules); **nv-stx-console** (carries signed desired state containing lock and time policy; stores no lock state or tokens); **nv-stx-verifier** (admission generations are fence inputs; admits restore targets; never grants writer ownership); **extension host and plugin workers** (CP-003 bulk jobs, CP-004 lifecycle, CP-005 backup, CP-007/CP-008 outputs, CP-017 GC planner: all proposals rechecked against locks and retention); **nv-stxctl** (writer-lock, retention and time commands; break-glass cannot bypass retention); **nv-stx-plugin** and the **PDK MCP adapter** (`tools/pdk-mcp/`: Object Lock and test-clock scenarios; debugging never suspends lease or retention checks) |
| Owning crates | `crates/nv-stx-locks/` (all LK types, state machines, guard evaluation, lock-token codec, lock policy, retention rules, trusted-time evaluation, `FreshnessProvider`); LK call sites inside `crates/nv-stx-kernel/` (publication and destructive-operation guards) are tagged `SEAM-06` |
| Consuming crates/services | `crates/nv-stx-kernel/`, `crates/nv-stx-object-io/`, `crates/nv-stx-metadata/` (byte codecs for the LK record families), `crates/nv-stx-s3/`, `crates/nv-stx-rpc/`, `crates/nv-stx-mgmt-api/`, `crates/nv-stx-auth/`, `crates/nv-stx-telemetry/`, `crates/nv-stx-extension/`, `crates/nv-stx-plugin-sdk/`, `crates/nv-stx-kms-client/`, `crates/nv-stx-config/`, `crates/nv-stx-testkit/`; `providers/cp-019-tikv-metadata/`, `providers/cp-021-s3/`, `providers/cp-018-authz/`, `providers/cp-023-admin/`, the CP-005 and CP-017 provider crates and the CP-003/CP-004 plugin crates (directory names per SEAM-01), `plugins/cp-007-validator/`, `plugins/cp-008-derived-output/`; `services/nv-stx-storage/`, `services/nv-stx-lb/`, `services/nv-stx-agent/`, `services/nv-stx-kms/`, `services/nv-stx-console/`, `services/nv-stx-verifier/`; `tools/nv-stxctl/`, `tools/nv-stx-plugin/`, `tools/pdk-mcp/`; `tests/scenarios/` |
| Machine-readable schemas | the `lk.*` rows of `schemas/telemetry/audit-kinds.v1.toml` (SEAM-18 §3.6, code range `0x0003xxxx`; that file is SEAM-18's, LK supplies the rows and their `details` schemas, named in the `details_schema` column; there is no per-seam audit fragment file) |
| Planned schemas (created with the code that first needs them) | `schemas/records/lk/writer-lock.v1`, `schemas/records/lk/version-protection.v1` (moved to the versioning/lock provider, 0.5, §3.14.1), `schemas/records/lk/bucket-object-lock-config.v1`, `schemas/records/lk/lock-policy.v1`, `schemas/records/lk/namespace-fence.v1`, `schemas/records/lk/time-policy.v1`, `schemas/records/lk/node-time-status.v1`, `schemas/records/lk/retention-expiry-block.v1`, `schemas/formats/lk/lock-token.v1` (payload layout of SEAM-02 §3.14 scoped-token envelope `token_kind` 3, plus golden envelope vectors), `schemas/openapi/lk-*.json` fragments (merged by SEAM-17), `schemas/errors/lk.v1.toml` (merged by SEAM-20), File suffixes follow SEAM-01, All to be created |
| Architecture sources | MVP §1 (L12, L34, L40, L42), §3 (L167, L212, L230-L236, L252, L278), §4 (L312, L329-L349), §6 (L395, L403-L405, L411-L413, L424-L428, L450, L458, L464-L466, L474-L475, L494-L500), §7 (L502-L572), §9 (L590-L613), §10 (L680, L742, L746-L750), §12 (L830, L852-L854, L874, L892, L928, L938, L965-L973), §13 (L977), §14 (L997-L1013), §15 (L1027, L1045, L1071), §16 (L1089-L1091, L1107), §17 (L1199-L1208), §18 (L1251, L1295-L1325, L1339, L1360, L1364), §19 L1398, §20 (L1420-L1436, L1469-L1498, L1511, L1534-L1540), §21 (L1554-L1584), §22 L1627, §23 (L1680, L1704, L1764); ADMIN §1-§9.7; MKT §1-§17; CPD; PDE §2-§7; DIST §2.1; PCFG §4-§5; COV §1-§10; CONF §1, §2, §5, §6, §8, §13-§15; NVI §2-§6; CHECK §H1, §Reviewed Areas, §Local and External Anchor Tables; FPC §4-§6; FUTURE-FEATURES FF-002, FF-005; FUTURE-AI-DATA-CENTER-PLAN §6; AI-DATA-FACTORY-FEATURE-GAPS §4 |

## 1 Purpose and boundary

This seam is the contract for **who may change an object, whether a stored version may be destroyed, and how stale actors are stopped**. [ARCH] The first MVP must prove cluster-wide retention and writer-lock enforcement (MVP §1 L42); requirement follow-up 3 is Cloudian retention/holds plus global writer exclusion through an explicitly identified nv-stx extension, with namespace-scoped quorum/fencing and reference tests (MVP §22 L1627). It owns:

1. **Global writer locks** (MVP §7 L558-L572): lock identity, the writer-lock record, its states (active, orphaned, recovery-blocked, released), heartbeat and orphan detection, the monotonic fencing counter, acquire/inspect/heartbeat/release/reconcile/administrative-break/transfer semantics, the lock token carried on S3 requests (`x-nv-stx-lock-token`; LK owns its payload, carried in the SEAM-02 §3.14 scoped-token envelope as `token_kind` 3), the inherited namespace/bucket/prefix lock policy, and the check that every publication repeats.
2. **S3 Object Lock** (MVP §7 L538-L556): bucket lock configuration, per-version retention (`GOVERNANCE`/`COMPLIANCE`) and legal hold, the governance-bypass rule, the single concurrency protocol that every destructive path uses, restore/backup preservation of protection, and the Cloudian reference target (MVP §7 L532-L536).
3. **Fencing epochs and generations** (MVP §12 L973; MVP §20 L1435-L1436): the registry of every epoch/generation used for fencing, the shared comparison rules, and the LK-owned values (namespace epoch, writer fencing counter, lock-policy generation, bucket lock-config generation, version protection generation, time-policy generation).
4. **Clock rules** (MVP §7 L552; ADMIN §9.4 L313): the trusted-time policy record, the bounded-error rules, the qualified-time state machine, expiry decisions, the persisted rollback high-water mark and the expiry block. [PROPOSED] This seam also owns the trusted-time authority that consumes `ClockQualitySource` observations, because no other seam owns it. The card clock servo belongs to the one owner recorded in the SEAM-26 ownership registry (never nv-stx); SEAM-19 DEP holds the `[time] servo_owner` configuration key, which must match that owner; SEAM-26 NVP supplies the `ClockQualitySource` adapter, which runs in an `nv-stx-provider@nvi-NN-*` process supervised by nv-stx-agent (see §3.15).
5. **`FreshnessProvider` hooks** (MVP §4 L329, L341): the baseline implementation and the before-commit, before-acknowledgement and read-authorization hook contract. The future witness protocol is CONF C4 and out of scope; [ARCH] the witness belongs to the customer trust authority together with the verifier and nv-stx-kms (CONF §5 L163).

**Explicit non-goals.** [ARCH] SMB share modes and byte-range locks are not claimed; only whole-object writer exclusion (MVP §7 L560). [ARCH] No binary/API compatibility with proprietary Cloudian or Nasuni file-lock protocols, and no native Cloudian S3 mutex API, is assumed (MVP §7 L536; MVP §23 L1680). [ARCH] Simultaneous active writers in independent clusters are not provided; asynchronous replication cannot give global writer exclusion, and one write authority remains until a separate global concurrency protocol is designed, with 64-node qualification per storage cluster (MVP §7 L572; AI-DATA-FACTORY-FEATURE-GAPS §4 L262; FUTURE-FEATURES FF-005 L84). [PROPOSED] Byte encoding of LK records in TiKV, the S3 header parsing and XML bodies, the HTTP routes and OpenAPI, the audit envelope, DMA completion mechanics and card time-sync daemons are owned by neighbours (table below); this document states only the interface.

| Neighbour | What crosses the boundary |
|---|---|
| SEAM-02 DM | Base identity types (`TenantId`, `NamespaceId`, `BucketId`, `ObjectKey`, `InternalGenerationId`, `PrincipalId`, `CommitId`), the generation/fencing-token newtypes including `WriterFenceRef`, `LockSessionId` and the LK generation newtypes (§3.4), the namespace lifecycle states that LK fence sub-states map to (§3.17), and the scoped-token envelope that carries lock tokens (`token_kind` 3, §3.8); LK defines their fencing meaning and the lock-token payload |
| SEAM-03 MD | Byte keys and value codecs for the LK record families, transactions, the shared-guard primitive, the mutation outbox and MVCC safe-point coordination |
| SEAM-05 IO | The publication protocol that calls the LK guards; `CommitId` and upload identities; ambiguous-commit reconciliation through `reconcile(commit_id)` |
| SEAM-07 S3 | Parsing of `x-amz-object-lock-*`, `x-amz-bypass-governance-retention` and `x-nv-stx-lock-token`; SigV4 signed-header verification; final S3 error mapping |
| SEAM-09 TR | Registered-buffer lifetime and DMA fencing; LK only requires that a fenced publication never releases buffers early |
| SEAM-13 ID | The namespace-scoped `ServiceSecretRing` of purpose `lock-token` (SEAM-13 §3.19): generation, delivery and rotation of lock-token sealing keys; LK states which roles need the ring and when a key may retire |
| SEAM-14 AUZ | Evaluation of `s3:BypassGovernanceRetention`, legal-hold and writer-lock actions and the authorization policy generation |
| SEAM-17 MGT | Routes `N/writer-locks`, lock-policy routes, `S/time-*`, `N/restores`, `nv-stxctl` bindings |
| SEAM-18 TEL | Audit envelope and ordering; LK lists the events it must emit |
| SEAM-19 DEP | The `[time] servo_owner` configuration key, which must equal the ClockServo owner recorded in the SEAM-26 ownership registry (never nv-stx; any PTP/Firefly use is qualified in M0, since the fsp01 card has no time sync today, brief §6); LK only reads it. The strict hardening of OS-level paths |
| SEAM-24 BAK | Backup replay order, protection ledger, restore staging and DR promotion; LK owns epoch advance, protective hold and lock recovery state |
| SEAM-26 NVP | The `ClockQualitySource` adapter (an `nv-stx-provider@nvi-NN-*` process supervised by nv-stx-agent, SEAM-26 §3.14, OD-NVP-02), the ClockServo ownership record and the semantics of `ClockQualityObservation`; LK owns how its observations are used |

## 2 Parties and responsibilities

| Party | Role in this seam | Must | Must not |
|---|---|---|---|
| `nv-stx-storage` (kernel in `crates/nv-stx-kernel/` + `crates/nv-stx-locks/`, with CP-019, CP-021, CP-018, CP-014, CP-017 providers in-process) | Authoritative enforcement point for S3-path mutations, retention, GC and expiry; hosts the orphan sweeper and the trusted-time evaluator | [ARCH] Recheck active lock state, current namespace epoch, owner/session and fencing counter inside the publication transaction (MVP §7 L568; MVP §9 L596); check protection through the single concurrency protocol on every destructive path (MVP §7 L550); revalidate capabilities rather than trust the LB (MVP §12 L874); use qualified time for expiry (MVP §7 L552) | [ARCH] Run plugin code inside the metadata transaction (MKT §6 L201); release buffers on a metadata fence alone (MVP §12 L928); treat a cached delete permission as sufficient (MVP §7 L550) |
| `nv-stx-lb` | Terminates TLS, verifies SigV4 including the signed lock-token header, forwards presented tokens in the normalized operation, routes lock/retention operations to a healthy metadata path | [ARCH] Keep durable lock state outside the instance (MVP §1 L34; MVP §12 L852); route HEAD/LIST/retention/lock operations to a healthy low-queue metadata path and preserve authoritative locks (MVP §12 L965); for multipart complete, DELETE and COPY preserve upload identity, conditional checks, writer fencing and the authoritative commit path, favouring source locality only within the same namespace (MVP §12 L967); keep final-validation and locking rules unchanged by rack-local PUT preference (MVP §18 L1312); preserve the orphan-lock and DMA fencing rules on member loss (MVP §12 L854). [PROPOSED] Reject a request whose `x-nv-stx-lock-token` is not in SigV4 `SignedHeaders` or whose token's plaintext envelope header names another namespace; run a `time::Evaluator` that serves `TrustedTime` to CP-021 for SigV4 skew, presigned expiry and S3 readiness (§3.15.1, OD-LK-08); that evaluator makes no expiry, retention or lock decision | [ARCH] Be the sole authority for locks (MVP §12 L852); grant ownership to itself (ownership belongs to the client session, MVP §12 L830). [PROPOSED] Cache a lock decision as authority or hold the namespace `lock-token` ring (the AEAD open happens in nv-stx-storage and the management host, §3.8) |
| `nv-stx-agent` built-in management host | Serves writer-lock, lock-policy, Object Lock management views, `S/time-*`, restore promotion and `/v1/recovery` | [ARCH] Use exact namespace/bucket/key plus owner/fence for lock actions (ADMIN §9.2 L281); run management bucket operations through the same canonical bucket authority and retention checks as S3, with no second bucket database (ADMIN §1 L15); keep cancellation from releasing retained protection (ADMIN §4 L151); fence old writers before restore promotion (ADMIN §9.4 L318). [PROPOSED] Execute lock actions through the same `nv-stx-locks` guard code as storage (OD-LK-16); hold the namespace `lock-token` ring (SEAM-13 §3.19) to seal tokens on acquire, reconcile, transfer and heartbeat re-issue and to open them on heartbeat, release and transfer (§3.8) | [ARCH] Offer arbitrary PATCH of lock owner or retain-until (ADMIN §9.2 L281); let recovery bypass retention or fencing (ADMIN §9.4 L320); let super administration bypass Object Lock (ADMIN §2 L87) |
| `nv-stx-agent` node agent | Supervises the `nv-stx-provider@nvi-NN-*` process that runs the `ClockQualitySource` adapter (SEAM-26 §3.14, OD-NVP-02) and forwards its observations to the local evaluators; delivers signed desired state containing lock/time policy | [ARCH] Feed clock-quality observations to the trusted-time policy only (NVI §2 NVI-08 L67; ADMIN §9.7 L364) | [ARCH] Set a retention frontier (ADMIN §9.7 L364); run a competing clock servo or change time to expire Object Locks (NVI §2 NVI-08 L67) |
| `nv-stx-kms` (only when selected features use keys) | Holds key versions on which retained versions and backups depend | [ARCH] Keep old key versions recoverable while WORM versions or backups depend on them (MVP §10 L680; MVP §18 L1319); refuse destructive key operations against retained data (MVP §18 L1302, L1321). [PROPOSED] Require a kernel `KeyRetentionClearance` for the exact `KeyRef` (§3.18) before destroying a key version | [ARCH] Let root deletion or rollback bypass retention (MVP §10 L742). [PROPOSED] Extend a lease because wall time is uncertain (§3.15.7) |
| `nv-stx-console` (headless registry/distribution backend; [PROPOSED] decision: service name confirmed by the product owner 31 Oct 2026, not named by the architecture) | Transports signed desired state that includes storage and lock policies (MVP §15 L1027) | [ARCH] Treat re-application of earlier settings as a new change that cannot weaken retention or revive fenced ownership (MVP §15 L1027) | [PROPOSED] Store lock records, lock tokens or retention state; deliver a lock policy that bypasses card-side LK validation |
| `nv-stx-verifier` (device verifier and service admission; [PROPOSED] decision: service name confirmed by the product owner 31 Oct 2026, not named by the architecture) | Issues admission results whose generations gate which nodes/roles may hold capabilities | [ARCH] Let expired or revoked admission drain/fence roles while preserving quorum and stored data (MVP §3 L278; MVP §18 L1323) | [PROPOSED] Grant writer ownership, alter retention, or re-admit a fenced placement epoch without reconciliation |
| Extension host and plugin workers (`crates/nv-stx-extension/`; CP-003, CP-004, CP-005, CP-007, CP-008, CP-017) | Propose deletes, lifecycle actions, outputs, backup checkpoints and GC candidates | [ARCH] Submit proposals that the kernel rechecks for locks and retention before effects (MVP §20 L1494; MKT §9 L426); CP-004 rechecks trusted time, legal hold, retention and writer fencing per action (CPD §3 L117) | [ARCH] Weaken Object Lock through `mutation.admit` (MKT §6 L210); override retained versions or holds through `object.retention-changed` (MKT §6 L209); undo a legal hold with a disposition (MKT §9 L342); publish after fencing (MKT §16 L716) |
| `nv-stxctl` | Local/remote CLI over the same management API | [ARCH] Apply the same validation, quorum, authorization and audit rules as remote operations (MVP §15 L1071) | [ARCH] Provide a break-glass path that bypasses retention or invents a replacement epoch (MVP §15 L1071) |
| `nv-stx-plugin` and PDK MCP adapter (`tools/nv-stx-plugin/`, `tools/pdk-mcp/`) | Drive real Object Lock and test-clock scenarios on the development card | [ARCH] Exercise real clock/uncertainty rules through explicit test-clock scenarios (PDE §5 L125); supply Object Lock scenarios (PDE §6 L129) | [ARCH] Suspend retention, authority or lease checks to make a debug run pass (PDE §5 L119); use workspace reset as a selective retained-object deletion API (PDE §2 L37) |
| TiKV/PD (via CP-019 only) | Stores lock, protection, policy, namespace-fence and time records; provides quorum-backed transactions | [ARCH] Hold namespace-enforced locks behind the broker (MVP §3 L167); stop mutations on quorum loss (MVP §6 L500) | [PROPOSED] Be treated as a trusted wall clock: committed database timestamps order recovery (MVP §14 L1007) but are not qualified time |
| HAProxy | TCP round robin in front of nv-stx-lb | [ARCH] Distribute connections with no sticky sessions (MVP §12 L830) | [ARCH] Terminate TLS, apply sticky affinity or access object locations (MVP §3 L161; MVP §12 L830). [PROPOSED] Hold any lock state or inspect `x-nv-stx-lock-token` (it never sees the decrypted request) |
| NVIDIA cuObject / DOCA RDMA (via CP-015) | Direct data paths that end in the same publication | [ARCH] Pass the same lock/fence checks as HTTPS (MVP §7 L568; MVP §12 L938) | [ARCH] Assume a metadata fence stops an issued DMA (MVP §12 L928) |
| DOCA Firefly (via `ClockQualitySource`, SEAM-26) | Clock-quality evidence | [ARCH] Contribute observations only (MVP §16 L1107) | [ARCH] Hold independent authority to expire locks (MVP §16 L1107) |
| Authenticated external time sources | Supply time evidence | [PROPOSED] Be admitted by `S/time-policy` and qualified in M0 | [PROPOSED] Be a single unauthenticated source in production |
| S3 clients (standard and lock-aware) | Standard clients get per-operation serialization; lock-aware clients use the management API plus the header | [ARCH] Lock-aware clients include `x-nv-stx-lock-token` in SigV4 signed headers (MVP §7 L564) | - |
| Asynchronous backup cluster / backup destinations | Hold replicated protection state | [ARCH] Preserve retention dates, holds and lock-policy generations (MVP §7 L556) | [ARCH] Act as a second lock authority (MVP §7 L572) |
| Cloudian HyperStore pinned reference release | Test oracle only | [ARCH] Be pinned with its client matrix (MVP §23 L1680) | [PROPOSED] Be a runtime dependency |

## 3 Contract

### 3.1 Vocabulary

| Term | Meaning | Tag |
|---|---|---|
| Workflow lock | A persistent, application-requested writer lock on one object identity, held by an authenticated client session through the management API | [ARCH] (MVP §7 L564, L570) |
| Operation lock | A short internal lock bound to one operation ID; reconciled once that operation's transaction outcome is known; never converted into a workflow lock | [ARCH] (MVP §7 L570); [PROPOSED] the operation ID is the SEAM-05 `CommitId` of the data-path publication attempt, not the SEAM-02 `OperationId` (a long-running management operation, SEAM-17) |
| Protection | Retention (`GOVERNANCE`/`COMPLIANCE` with retain-until), legal hold, restore protective hold | [ARCH] (MVP §7 L544-L546; MVP §14 L1013) |
| Destructive path | Version deletion, DeleteObjects item, lifecycle expiry, namespace teardown, GC retirement, destructive administration | [ARCH] (MVP §7 L550) |
| Fence | A rejection caused by a stale epoch, generation or counter | [ARCH] (MVP §12 L973) |
| Global | Authoritative across the namespace's participating nodes, ingress endpoints and synchronous failure domains; never shared across namespaces | [ARCH] (MVP §7 L536) |
| Qualified time | A time interval `[lower, upper]` produced by the trusted-time authority under the current time policy | [PROPOSED] (realises MVP §7 L552) |

### 3.2 Crate layout and code tagging

[PROPOSED] `crates/nv-stx-locks/` is pure logic plus traits: no network, no TiKV client, no clock reads except through the `TrustedTime` and `MonotonicClock` traits, so every decision is unit- and golden-testable. Transaction plumbing stays in `nv-stx-kernel` and `nv-stx-metadata`; SEAM-01 confirms the dependency direction (`nv-stx-kernel` → `nv-stx-locks` → `nv-stx-types`, `nv-stx-errors`, `nv-stx-metadata` traits); `nv-stx-locks` → `nv-stx-metadata` is its only same-layer L2 edge, listed in SEAM-01 §3.3 `layers.toml`. `ClockQualityObservation` is declared in `nv-stx-types` (SEAM-02 §3.7a) and re-exported by `nv-stx-locks` under SEAM-01 OD-WS-20 (b) (= SEAM-26 OD-NVP-19 (b)), so no `nv-stx-locks` → `nv-stx-platform` edge exists; if M0 selects OD-WS-20 (a), the re-export path and that edge are added together with SEAM-01 §3.3.

```toml
# crates/nv-stx-locks/Cargo.toml  [PROPOSED]
[package]
name = "nv-stx-locks"
[package.metadata.nv-stx]
seams-owned    = ["SEAM-06"]
seams-consumed = ["SEAM-02", "SEAM-03", "SEAM-14", "SEAM-15", "SEAM-18", "SEAM-20", "SEAM-26"]
# SEAM-15: KeyRef in KeyRetentionClearance (§3.18); SEAM-26: ClockQualityObservation semantics (§3.15.4; type in nv-stx-types, SEAM-02 §3.7a)
```

```rust
// crates/nv-stx-locks/src/lib.rs  [PROPOSED]
#![forbid(unsafe_code)]
pub const SEAM_VERSION: &str = "0.1";

pub mod epoch;      // §3.3-§3.4 fencing registry, FenceSet, comparison rules
pub mod identity;   // §3.5 LockIdentity, canonical digest
pub mod writer;     // §3.6-§3.13 writer-lock record, state machine, guard, service trait
pub mod token;      // §3.8 kind-3 payload codec over the SEAM-02 envelope, header checks, verification order
                    // (the AEAD seal/open itself runs in nv-stx-kernel and the management host with the SEAM-13 ring key)
pub mod policy;     // §3.10 lock policy inheritance
pub mod retention;  // §3.14 Object Lock config, version protection, protection guard
pub mod time;       // §3.15 time policy, qualified time, expiry decisions
pub mod freshness;  // §3.16 FreshnessProvider
pub mod recovery;   // §3.17 namespace epoch advance, protective hold, lock recovery
pub mod audit;      // §3.19 event payloads (envelope owned by SEAM-18)
pub mod error;      // §6.2 LkError -> nv-stx-errors (SEAM-20)
```

[PROPOSED] Every enforcement site carries a grep-able tag, for example `// SEAM-06 INV-LK-04: recheck writer fence inside publication txn`, in `nv-stx-kernel`, `cp-021-s3`, `cp-019-tikv-metadata`, the management host and CP-017.

### 3.3 Fencing epoch and generation registry

[ARCH] One authoritative epoch governs new allocations, and scoped namespace/lock generations govern data authority; removed or replaced instances are fenced, writes under old epochs are rejected and rejoin requires explicit reconciliation (MVP §12 L973). [ARCH] The kernel owns writer fencing, policy-generation guards and accepted recovery epochs (MVP §20 L1435-L1436). The registry below lists every epoch/generation that fences work. LK owns the values marked LK; others are owned by the named seam and only listed so that one table states the shared rules.

| Epoch / generation | Scope | Value owner | Advanced when | Checked at | Tag |
|---|---|---|---|---|---|
| `NamespaceEpoch` | namespace | LK | restore promotion, DR promotion, namespace suspension, explicit fence | every publication, lock-token use, internal capability use | [ARCH] advance on restore/DR (MVP §6 L466; MVP §7 L572; MVP §14 L1013); [PROPOSED] advance on suspension (OD-LK-14) |
| `FencingCounter` | lock identity | LK | acquire, transfer, reconcile-reactivate, administrative break, restore recovery-block | publication, heartbeat, release, transfer | [ARCH] monotonic (MVP §7 L562); new counter on break (MVP §7 L570) |
| `LockPolicyGeneration` | namespace (one sequence for namespace, bucket and prefix policies) | LK | any lock-policy change | acquire, publication | [ARCH] committed generation; one authority (MVP §7 L566; COV §2 L69) |
| `BucketLockConfigGeneration` | bucket | LK | `PutObjectLockConfiguration` | publication (default retention) | [PROPOSED] |
| `ProtectionGeneration` | object version | LK | retention change, legal-hold change, protective hold set/cleared | every destructive path | [PROPOSED] realises MVP §7 L550 |
| `TimePolicyGeneration` | deployment | LK | `PATCH S/time-policy` | every expiry decision | [ARCH] exposed (ADMIN §9.4 L313) |
| `LockTokenKeyGeneration` | namespace | SEAM-13 allocates it as the `key_id` of the namespace `lock-token` ring (SEAM-13 §3.19); LK records the current value in the namespace-fence record and decides when a key may retire (§3.8) | namespace creation, ring rotation, restore (new ring generation) | token verification (envelope `sealing_key_id`) | [PROPOSED] |
| Authorization policy generation | namespace/bucket/prefix | SEAM-14 AUZ | ACL/policy change | auth guard | [ARCH] (MVP §13 L977) |
| Key-policy generation | namespace/key | SEAM-15/SEAM-22 | key policy change | key release, freshness hook context | [ARCH] (MVP §4 L341) |
| Cluster allocation epoch, node placement epoch | deployment / node | SEAM-11 TOP | membership change; node fenced or replaced | worker filter, allocation, rebuild | [ARCH] (MVP §12 L892, L973; MVP §17 L1201) |
| Binding/pipeline generation; job lease fence | binding / job | SEAM-16 EXT | binding change; lease grant | output publication | [ARCH] (MKT §4 L161; MKT §16 L716); removal/reinstallation keeps existing runtime fencing (MVP §20 L1420) |
| Authentication-provider generation | provider / realm | SEAM-14 AUZ | provider disable or removal | dependent sessions, temporary credentials, callbacks | [ARCH] disable/removal revokes sessions and fences callbacks under current generations (MVP §20 L1428) |
| MVCC reader lease; GC coordinator lease | deployment (all namespaces plus infrastructure catalog) | SEAM-03 MD (CP-019) | reader registration/renewal; coordinator election | snapshot reads, safe-point advance | [ARCH] one fenced GC coordinator per deployment; no reader receives a usable lease after GC passes its timestamp; expired readers fenced (MVP §6 L403-L405; CPD §4 L159; CHECK §H1 L56) |
| Quota grant generation | tenant/user/namespace | SEAM-21 ADM | grant issue/rebalance | reservation | [ARCH] (ADMIN §6 L214); never reclaimed until the previous consumer is fenced (MVP §6 L458) |
| Upload identity, `CommitId` (publication attempt) | upload / publication attempt | SEAM-05 IO, SEAM-03 MD | initiate / W1 admission | complete, retry, `reconcile(commit_id)` | [ARCH] (MVP §9 L592; MVP §12 L971) |
| Buffer / worker-slot ownership generation | buffer, worker slot | SEAM-09 TR, SEAM-16 EXT | reuse after fence and clear | DMA submit, completion | [ARCH] (MVP §6 L428) |
| Development-mode epoch | node | SEAM-17/SEAM-19 | development enable/disable | sessions, uploads, debug | [ARCH] (COV §3 L81) |
| Admission generation | node/service | SEAM-13 ID | admission, revocation | credential/key/capability issue | [ARCH] (MVP §18 L1323) |

Shared rules for every entry (the LK fencing contract):

| Rule | Tag |
|---|---|
| Values are non-zero unsigned 64-bit (SEAM-02 §3.8 `Generation` over `NonZeroU64`, first value 1; except `LockTokenKeyGeneration`, SEAM-02's one `NonZeroU32` generation, because it is the SEAM-02 envelope `sealing_key_id` and the SEAM-13 ring `key_id`), strictly increasing, never reused, never decremented, including across restore (restore jumps them, §3.17 steps 2 and 6; LK asks SEAM-13 to allocate `lock-token` key IDs strictly increasing per namespace, including across a restore's new ring generation) | [PROPOSED] |
| A value is persisted in a quorum-backed record before any capability, token or permit carrying it is issued | [PROPOSED] |
| "Current" checks compare by exact equality with the authoritative value read inside the guarding transaction; floors compare with `>=` | [PROPOSED] |
| A stale epoch is a rejection | [ARCH] reject old epochs (MVP §12 L969, L973) |
| A missing, unknown or unparseable epoch in a capability or record is a rejection, never a default | [PROPOSED] by analogy with the rule that missing, inconsistent or stale ownership rejects (MVP §6 L413) and that missing or unknown format metadata is never defaulted (MVP §4 L339) |
| Placement and routing hints never change the fencing outcome | [ARCH] (MVP §18 L1307; MVP §12 L973) |
| Public APIs never set an epoch or generation; only the owning authority advances it | [ARCH] (COV §1 L25; MVP §15 L1071) |
| Partitioned nodes cannot redefine the cluster or grant new writer ownership | [ARCH] (MVP §12 L973) |
| A metadata fence does not stop an already-issued DMA; buffers stay owned until completion or device fencing; process death or core stop/restart is not DMA completion | [ARCH] (MVP §12 L928; MVP §7 L570; CONF §6 L306; MKT §5 L188; MKT §11 L547) |
| The broker verifies writer ownership and the current fence before transfer submission and again before final publication; long-lived transfers recheck capability policy at bounded intervals and fence revoked transfers without reusing live buffers | [ARCH] (MKT §9 L440; MKT §6 L245) |

### 3.4 FenceSet: pin at start, recheck at publication

[ARCH] Write step 1 pins the bucket pipeline, provider profile and authorization generations together with upload identity, writer fence and placement generation (MVP §9 L592); step 5 rechecks authority, conditional head, locks/fences and the receipt set under the CP-019 transaction guard (MVP §9 L596). [ARCH] Internal capabilities carry the writer fencing counter where relevant (MVP §9 L613). [PROPOSED] `FenceSet` is the single carrier for those values; SEAM-05 decides when it is pinned, LK defines the comparison.

[PROPOSED] SEAM-02 owns the generation-counter and fencing-token newtypes, so they are declared in `crates/nv-stx-types/`; LK owns their meaning and every rule in §3.3. The LK generation newtypes `FencingCounter`, `LockPolicyGeneration`, `BucketLockConfigGeneration`, `ProtectionGeneration` and `TimePolicyGeneration` (each a SEAM-02 `Generation` over `NonZeroU64`: `0` unrepresentable, first value 1, checked `next()` that never wraps), `LockTokenKeyGeneration` (SEAM-02's one `NonZeroU32` generation), the session identifier `LockSessionId` (SEAM-02 `TypedId` kind `0x0023` `ls`; a CSPRNG value issued at acquire, reconcile and transfer) and the fence reference `WriterFenceRef` are SEAM-02 types (SEAM-02 §3.8 for the generations and `WriterFenceRef`, §3.2 for `LockSessionId`), so capabilities, upload records, version records and freshness hooks use one fence shape. `FenceSet` stays in `nv-stx-locks`.

```rust
// crates/nv-stx-locks/src/epoch.rs  [PROPOSED]
use nv_stx_types::{NamespaceEpoch, PolicyGeneration, BindingGeneration, PlacementGeneration,
                   UploadId, FencingCounter, LockPolicyGeneration, BucketLockConfigGeneration,
                   LockSessionId, WriterFenceRef};

// WriterFenceRef is defined by SEAM-02 §3.8; fields shown for reference only:
//   identity_digest: [u8; 32]        §3.5 canonical digest
//   fencing_counter: FencingCounter
//   session:         LockSessionId
//   namespace_epoch: NamespaceEpoch

/// Pinned at operation admission, carried in internal capabilities (SEAM-08),
/// rechecked inside the publication transaction.
#[derive(Clone, Debug)]
pub struct FenceSet {
    pub namespace_epoch: NamespaceEpoch,                    // LK
    pub writer: Option<WriterFenceRef>,                     // LK
    pub lock_policy_generation: LockPolicyGeneration,       // LK
    pub bucket_lock_config: Option<BucketLockConfigGeneration>, // LK, lock-enabled buckets
    pub authz_policy_generation: PolicyGeneration,          // SEAM-14 value
    pub binding_generation: Option<BindingGeneration>,      // SEAM-16 value
    pub placement_generation: Option<PlacementGeneration>,  // SEAM-11 value
    pub upload: Option<UploadId>,                           // SEAM-05 value
}

pub enum FenceCheck {
    Current,
    /// Re-evaluate under the new value (policy changes); not a rejection by itself.
    Reevaluate { member: FenceMember },
    Fenced { member: FenceMember },   // maps to LK_FENCED / LK_NAMESPACE_EPOCH_STALE
}
```

| Member | On mismatch at publication | Tag |
|---|---|---|
| `namespace_epoch` | `Fenced` (`LK_NAMESPACE_EPOCH_STALE`) | [ARCH] (MVP §7 L568) |
| `writer` | `Fenced` (`LK_FENCED`) | [ARCH] (MVP §7 L568) |
| `lock_policy_generation` | `Reevaluate`: apply the current effective policy; reject only if it now forbids the write | [ARCH] coordinate with in-flight publication (MVP §7 L566); [PROPOSED] re-evaluation rule |
| `bucket_lock_config` | `Reevaluate`: apply the current default retention at publication | [ARCH] defaults applied atomically at publication (MVP §7 L550) |
| `authz_policy_generation`, `binding_generation` | Owned by SEAM-14 / SEAM-16 | [ARCH] (MVP §9 L596) |
| `placement_generation`, `upload` | Owned by SEAM-11 / SEAM-05 | [ARCH] (MVP §9 L592) |

### 3.5 Lock identity and canonical digest

[ARCH] A lock identity is `(tenant-id, namespace-id, bucket-id, exact-key)`, including keys not yet created; identical bucket/key names in different namespaces never contend; locks are per object, not one cluster-wide mutex (MVP §7 L562). [ARCH] Keys are exact byte strings, never normalized or interpreted as paths (MVP §7 L528).

```rust
// crates/nv-stx-locks/src/identity.rs  [PROPOSED]
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct LockIdentity {
    pub tenant: TenantId,
    pub namespace: NamespaceId,
    pub bucket: BucketId,     // immutable bucket ID, never the bucket name
    pub key: ObjectKey,       // exact unnormalized bytes (SEAM-02 bounds)
}
impl LockIdentity {
    /// SHA-256("nv-stx/SEAM-06/lock-identity/v1" || 0x00 || tenant || namespace
    ///          || bucket || u32_be(key.len()) || key)
    pub fn digest(&self) -> [u8; 32];
}
```

[PROPOSED] The digest is used in tokens, capabilities and logs; it is not the TiKV key. The TiKV key for the writer-lock family is `(tenant-id, namespace-id, bucket-id, object-key)` per MVP §6 L475, byte-encoded by SEAM-03. [PROPOSED] Identifier widths in the digest and token follow SEAM-02; the layouts below assume 16-byte identifiers (OD-LK-20).

### 3.6 Writer-lock record

[ARCH] The record family is `(tenant-id, namespace-id, bucket-id, object-key)` → owner/session, active or orphaned state, heartbeat, fencing counter and generation, distinct from object head (MVP §6 L475). [ARCH] The namespace database is the sole authority for owner principal/session, lock state, base object generation, policy generation and the fencing counter (MVP §7 L562). Logical schema `schemas/records/lk/writer-lock.v1` [PROPOSED]:

| Field | Type | Size | Units / rules | Tag |
|---|---|---|---|---|
| `format_version` | u16 | 2 B | `1`; unknown required version ⇒ reject (fail closed) | [PROPOSED] |
| `kind` | enum u8 | 1 B | `1` workflow, `2` operation | [ARCH] distinction (MVP §7 L570) |
| `commit_id` | `CommitId` (SEAM-02 ID kind `0x0006`, SEAM-05 §3.5) | 16 B | only for `kind=operation`: the publication attempt the operation lock serializes | [PROPOSED] |
| `state` | enum u8 + payload | 1 B + | `1` active, `2` orphaned, `3` recovery-blocked, `4` released (tombstone) | [ARCH] active/orphaned (MVP §6 L475); recovery-blocked (MVP §6 L466); [PROPOSED] tombstone |
| `owner_principal` | `PrincipalId` | 16 B | authenticated principal (SEAM-14) | [ARCH] (MVP §7 L562) |
| `owner_session` | `LockSessionId` | 16 B | random, replaced on reactivate/transfer | [ARCH] owner/session (MVP §7 L562) |
| `client_session_label` | UTF-8 | ≤ 128 B | display only, never authority | [PROPOSED] |
| `fencing_counter` | u64 | 8 B | strictly increasing per identity, across tombstone GC (§3.12) | [ARCH] (MVP §7 L562) |
| `acquired_epoch` | `NamespaceEpoch` u64 | 8 B | epoch at acquire/last reconcile | [ARCH] epoch check (MVP §7 L568) |
| `base_generation` | `Option<InternalGenerationId>` | 0/16 B | head generation read in the acquire transaction; `None` when the key is absent | [ARCH] base object generation (MVP §7 L562) |
| `last_published_generation` | `Option<InternalGenerationId>` | 0/16 B | updated by each publication under this counter | [PROPOSED] |
| `lock_policy_generation` | u64 | 8 B | effective policy generation at acquire/reconcile | [ARCH] (MVP §7 L562) |
| `token_key_generation` | u32 | 4 B | `LockTokenKeyGeneration` (SEAM-13 `lock-token` ring `key_id`, the envelope `sealing_key_id`) under which the current token was sealed; drives key retirement (§3.8) | [PROPOSED] |
| `heartbeat_seq` | u64 | 8 B | +1 per accepted heartbeat | [PROPOSED] |
| `heartbeat_interval_ms` | u32 | 4 B | bounded by policy | [PROPOSED] |
| `orphan_after_ms` | u32 | 4 B | bounded by policy | [PROPOSED] |
| `acquired_at`, `last_heartbeat_at`, `state_changed_at` | `UnixMillis` i64 + `TimeQuality` u8 | 9 B each | informational only; never used for a safety decision | [PROPOSED] |
| `orphan_reason` | enum u8 | 1 B | `heartbeat_loss`, `admin_marked` | [PROPOSED] |
| `recovery` | `Option<{restore_id, restored_at_epoch}>` | - | set in recovery-blocked | [PROPOSED] |
| `release` | `Option<{kind: owner\|admin_break\|reconciled, actor, audit_event_id}>` | - | set in released | [PROPOSED] |
| `idempotency` | `[{key_digest: [u8;32], op: u8, result_ref}]` | ≤ 4 entries | last lock actions for replay | [ARCH] idempotency (ADMIN §3 L100) |
| `record_revision` | u64 | 8 B | +1 on every write; CAS token for management `If-Match` | [PROPOSED] (OD-LK-03) |
| `extensions` | `Vec<{tag: u16, required: bool, bytes}>` | ≤ 1 KiB | unknown `required=true` ⇒ reject | [ARCH] required-capability handling (MVP §4 L339) |

[ARCH] Every lock record carries verified tenant and namespace ownership (MVP §6 L413). [PROPOSED] The record is SEAM-03 namespace family `0x12` WriterLock (tuple `bucket_id`, `key`), and SEAM-03 writes its sweeper index `0x18` WriterLockStateIndex (`state`, `bucket_id`, `key`) in the same transaction as every state change (SEAM-03 §3.4.4); the value codec is SEAM-03's versioned record codec; LK supplies the logical schema and golden fixtures.

[ARCH] The object version record carries "lock generation" (MVP §6 L474). [PROPOSED] LK defines it as `published_under: Option<WriterFenceRef>`: the fence of the workflow lock that authorized the publication, `None` when the key was unlocked (OD-LK-03).

### 3.7 Writer-lock state machine

```mermaid
stateDiagram-v2
    [*] --> Active: acquire (counter = floor + 1)
    Released --> Active: acquire (counter + 1)
    Active --> Active: heartbeat (same counter)
    Active --> Active: transfer or reconcile-reactivate (counter + 1, new session)
    Active --> Orphaned: sweeper observes unchanged heartbeat_seq for orphan_after
    Active --> Released: owner release (counter kept in tombstone)
    Active --> Released: administrative-break (counter + 1)
    Orphaned --> Active: reconcile reactivate (counter + 1, new session)
    Orphaned --> Released: reconcile resolve-and-release or administrative-break (counter + 1)
    Active --> RecoveryBlocked: restore or DR promotion (counter + 2^32, §3.17)
    Orphaned --> RecoveryBlocked: restore or DR promotion (counter + 2^32, §3.17)
    RecoveryBlocked --> Active: reconcile reactivate by owner principal (counter + 1)
    RecoveryBlocked --> Released: resolve-and-release or administrative-break (counter + 1)
    Released --> [*]: tombstone GC (raises namespace counter floor)
```

| From | Event | Guard (all inside one quorum-backed transaction) | To | Counter | Audit event | Tag |
|---|---|---|---|---|---|---|
| none / released | `acquire` | authorized `nvstx:AcquireWriterLock`; effective policy mode ≠ `off`; namespace active and epoch current; optional `expected_head` matches | active | `max(tombstone, floor) + 1` | `lk.writer_lock.acquired` | [ARCH] quorum transaction (MVP §7 L568); [PROPOSED] guards |
| active | `acquire` with same idempotency key and session | - | unchanged | = | none (replay) | [ARCH] (ADMIN §3 L100) |
| active / orphaned / recovery-blocked | `acquire` by anyone else | - | unchanged; `LK_LOCK_HELD`/`LK_LOCK_ORPHANED`/`LK_LOCK_RECOVERY_BLOCKED` | = | `lk.writer_lock.acquire_denied` (A1, §3.19) | [ARCH] one owner (MVP §7 L560) |
| active | `heartbeat(token)` | token matches session, counter, principal | active, `heartbeat_seq + 1` | = | none | [PROPOSED] |
| active | `heartbeat(token)` with `acquired_epoch` ≠ namespace epoch | - | unchanged; `LK_NAMESPACE_EPOCH_STALE` | = | none | [PROPOSED] |
| active | sweeper observation (§3.11) | CAS on `heartbeat_seq` and `record_revision` | orphaned | = | `lk.writer_lock.orphaned` | [ARCH] lost contact ⇒ orphaned (MVP §7 L570) |
| orphaned | `heartbeat` or reconnect | - | unchanged; `LK_LOCK_ORPHANED` | = | none | [ARCH] no reactivation by heartbeat (MVP §7 L570) |
| active | `release(token)` | token matches; no in-doubt publication under this counter (§3.12) | released (`owner`) | kept | `lk.writer_lock.released` | [ARCH] (MVP §7 L570) |
| active | `transfer(token, to_principal)` | token matches; `to_principal` authorized to acquire | active (new owner, new session) | +1 | `lk.writer_lock.transferred` | [ARCH] transfer via quorum transaction (MVP §7 L568); [PROPOSED] API (OD-LK-11) |
| orphaned / active with stale epoch / recovery-blocked | `reconcile(reactivate)` | owner principal; old token or explicit acknowledgement of current head; owner's in-doubt operations resolved | active (new session, current epoch) | +1 | `lk.writer_lock.reconciled` | [ARCH] quorum-backed reconciliation (MVP §7 L570; MVP §6 L466) |
| orphaned / recovery-blocked | `reconcile(resolve_and_release)` | owner or `nvstx:ReconcileWriterLock`; in-doubt operations resolved | released (`reconciled`) | +1 | `lk.writer_lock.reconciled` | [ARCH] recover owner's operation (MVP §7 L570) |
| active / orphaned / recovery-blocked | `administrative-break(expected_counter, reason)` | `nvstx:BreakWriterLock` at namespace/bucket/prefix scope; `expected_counter` equals current | released (`admin_break`) | +1 | `lk.writer_lock.broken` | [ARCH] scoped authority, new counter, audit (MVP §7 L570) |
| active / orphaned | restore or DR promotion (§3.17) | performed by the restore transaction | recovery-blocked | + 2^32 | `lk.writer_lock.recovery_blocked` | [ARCH] (MVP §6 L466; MVP §14 L1013); [PROPOSED] jump size |
| released | tombstone GC (§3.12) | tombstone older than retention | deleted; floor raised | floor ≥ counter | none | [PROPOSED] |
| any | unknown state value (newer format) | - | treated as held; `LK_UNSUPPORTED_RECORD` | = | `lk.record.unsupported` | [PROPOSED] fail closed |

[ARCH] Holding a writer lock never authorizes bypassing WORM retention, ACLs or namespace ownership (MVP §7 L568). [ARCH] Readers are not blocked: permitted readers access the last committed version (MVP §7 L560).

### 3.8 Lock token (`x-nv-stx-lock-token`)

[ARCH] Participating S3 requests carry a documented signed capability; `x-nv-stx-lock-token` is a proposed nv-stx extension name, not an AWS or Cloudian name, and must be included in SigV4 signed headers (MVP §7 L564; OD-LK-01). [ARCH] Lock tokens cannot be replayed in another namespace (MVP §6 L450). [ARCH] Logs redact raw lock capabilities (MVP §16 L1089).

**Envelope** [PROPOSED]: a lock token is a SEAM-02 §3.14 scoped-token envelope with `token_kind = 3` and the has-bucket flag set. SEAM-02 owns the envelope (header, AEAD placement, nonce rule, uniform invalid-token error); LK owns only the payload, the field values below and the verification order. `schemas/formats/lk/lock-token.v1` holds the payload layout and the golden envelope vectors (regenerated for this layout; the earlier 184-byte HMAC layout is withdrawn and has no vectors).

Plaintext header (SEAM-02 §3.14 offsets, big-endian; bytes `0..93` are the AEAD associated data, readable without a key):

| Offset | Size | Field | Value for a lock token |
|---|---|---|---|
| 0 | 1 | `envelope_version` | `1` |
| 1 | 1 | `token_kind` | `3` (writer-lock token) |
| 2 | 2 | `flags` | `0x0001` (bit 0 has-bucket set); other bits 0 |
| 4 | 1 | `authority_scope` | `2` (cluster): the token must open on any nv-stx-storage instance and management host of the cluster |
| 5 | 16 | `authority_id` | `ClusterId` |
| 21 | 16 | `tenant_id` | tenant of the lock identity |
| 37 | 16 | `namespace_id` | namespace of the lock identity; must equal the endpoint-bound namespace |
| 53 | 16 | `bucket_id` | immutable bucket ID of the lock identity |
| 69 | 8 | `scope_generation` | `NamespaceEpoch` at issue (OD-LK-23) |
| 77 | 8 | `expires_at_ms` | `issued_at_ms` + tombstone retention (§3.12, OD-LK-19), so a release retry against the tombstone still opens; `2^64 − 1` when issued without qualified time (Expiry, below); never zero |
| 85 | 4 | `sealing_key_id` | namespace `LockTokenKeyGeneration` = `key_id` of the namespace `lock-token` ring (SEAM-13 §3.19) |
| 89 | 4 | `payload_len` | `89`; any other value ⇒ `LK_TOKEN_INVALID` |

Encrypted payload v1 (89 B, big-endian):

| Payload offset | Size | Field | Rule |
|---|---|---|---|
| 0 | 1 | `flags` | bit 0 = workflow lock; other bits must be 0 |
| 1 | 32 | `identity_digest` | §3.5 digest of the full identity |
| 33 | 8 | `namespace_epoch` | epoch at issue; must equal header `scope_generation` |
| 41 | 8 | `fencing_counter` | counter at issue |
| 49 | 16 | `lock_session_id` | session at issue |
| 65 | 16 | `owner_principal_id` | owner at issue |
| 81 | 8 | `issued_at_ms` | informational; never a safety input |

The envelope ends with the 12-byte AEAD nonce and 16-byte tag (SEAM-02 §3.14; AES-256-GCM, the SEAM-13 ring algorithm). Total: 93 + 89 + 28 = **210 bytes**.

**Text form** [PROPOSED]: the envelope in base64url without padding, as for every SEAM-02 scoped token: exactly 280 characters. ABNF: `lock-token = 280base64url-char`. There is no text prefix (the former `nvstxlk1.` prefix is dropped; `envelope_version` and `token_kind` identify the token). Whitespace, padding, any prefix or any other length ⇒ `LK_TOKEN_INVALID`.

**Verification order** [PROPOSED]:

| Step | Where | Check | Failure |
|---|---|---|---|
| 1 | nv-stx-lb | header listed in SigV4 `SignedHeaders` (SEAM-07 verifies) | `LK_TOKEN_INVALID` → 400 `InvalidArgument` |
| 2 | nv-stx-lb, plaintext header only (no key) | strict base64url decode; length 210; `envelope_version` 1; `token_kind` 3; `flags` exactly has-bucket; `authority_scope` 2 and `authority_id` = this cluster; `payload_len` 89; `expires_at_ms` ≠ 0 | `LK_TOKEN_INVALID` |
| 3 | nv-stx-lb, plaintext header only | header `tenant_id`/`namespace_id` equal the authenticated endpoint namespace | `LK_TOKEN_INVALID`, rendered exactly as steps 1, 2, 4 and 5 (400 `InvalidArgument`), so a foreign-namespace token is indistinguishable from a malformed one (no disclosure, no oracle; SEAM-20 §3.9 concealment table) |
| 4 | nv-stx-storage kernel (the management host for lock routes) | `sealing_key_id` names an accepted key of the namespace `lock-token` ring: `Active` or `VerifyOnly` (rotation rule below) | `LK_TOKEN_INVALID` |
| 5 | nv-stx-storage kernel (the management host for lock routes) | AEAD open with that ring key, header bytes `0..93` as associated data; payload `flags` valid; payload `namespace_epoch` = header `scope_generation`; not expired (below) | `LK_TOKEN_INVALID` |
| 6 | nv-stx-storage kernel | header `bucket_id` and payload `identity_digest` match the target identity | token ignored for this identity |
| 7 | nv-stx-storage kernel, inside the publication transaction | record state, counter, session, principal, epoch (§3.9) | per §3.9 table |

On management lock routes (heartbeat, release, transfer, reconcile) the nv-stx-agent management host performs steps 2-6 itself and step 1 does not apply. SEAM-02's uniform "invalid token" answer covers steps 1-6. A stale `scope_generation` of the caller's own namespace is reported by step 7 as `LK_NAMESPACE_EPOCH_STALE` (§3.9 row 8), which discloses nothing about another namespace [PROPOSED]. **Expiry** [PROPOSED]: the issuer sets `issued_at_ms = qualified.upper` and `expires_at_ms = issued_at_ms + tombstone retention` from its node's `TrustedTime` (the local nv-stx-storage or nv-stx-lb evaluator, §3.15.1); while that time is unqualified it sets `expires_at_ms = 2^64 − 1` (unbounded) and the first heartbeat after time qualifies re-issues the token. `expires_at_ms` bounds token lifetime but is not a safety input, because step 7 checks the authoritative record and a token whose record was garbage-collected meets §3.9 row 4 (`LK_FENCED`). A verifier therefore rejects a token as expired only when `qualified.lower ≥ expires_at_ms` (§3.15); while its time is unqualified it makes no expiry comparison and step 7 alone decides.

**Key custody** [PROPOSED] (OD-LK-05): sealing keys are the namespace-scoped SEAM-13 §3.19 `ServiceSecretRing` of purpose `lock-token`. SEAM-13 delivers it only to admitted identities whose role policy lists that purpose: nv-stx-storage (kernel verification) and the nv-stx-agent management host (sealing on acquire, reconcile, transfer and heartbeat re-issue; opening on heartbeat, release and transfer). nv-stx-lb, plugin workers, nv-stx-console and TiKV/PD never receive it. Namespace scope makes every lock token unusable after namespace deletion (SEAM-13 §3.19). The ring is a service secret, not a data key, so the no-KMS profile issues and verifies lock tokens without nv-stx-kms. Restore always creates a new ring generation whose only key has a fresh key ID, so no pre-restore token opens (§3.17 step 5).

**Rotation rule** [PROPOSED], in ring key IDs: a rotation makes key `k+1` `Active` and moves `k` to `VerifyOnly`; the accepted set is {`Active`, `VerifyOnly`}, never more than two keys. Each heartbeat for a lock whose record has `token_key_generation = k` returns a token re-sealed under `k+1` (same session and counter) and updates the record. Key `k` moves to `Retired` when the LK sweeper reports that no active, orphaned or recovery-blocked record references it, or at the latest when every token sealed under it has expired (tombstone retention after it became `VerifyOnly`, which is SEAM-13's "longest token lifetime of that purpose"); an owner whose record still names a retired key reconciles with `acknowledge_head` instead of the old token (§3.11). A further rotation while a `VerifyOnly` key is still accepted is deferred, and an explicit rotation request is refused with `LK_POLICY_VIOLATION`. Restore is the exception: it retires every previous key at once. **Re-issue** [PROPOSED]: a heartbeat also returns a re-sealed token (same session and counter, current `Active` key) when, by qualified time, less than half of the tombstone retention remains before the presented token's `expires_at_ms`, or when the presented token is unbounded and time is now qualified, so an active lock held longer than the tombstone retention keeps a usable token (OD-LK-15 sets no maximum hold time). [PROPOSED] Logs and traces record only `lock_token_fp` = first 8 bytes of SHA-256(token bytes), hex. [PROPOSED] A token is returned only by acquire, reconcile, transfer and a re-issuing heartbeat, never by inspect/list, matching the secret-once rule (ADMIN §3 L97).

[PROPOSED] Multiple tokens: the header may carry a comma-separated list of at most 16 tokens (for DeleteObjects; at most 16 × 280 + 15 = 4,495 characters); nv-stx-lb applies steps 2-3 to each, and the kernel matches each opened token to its key by `identity_digest` (OD-LK-10). [PROPOSED] On GET/HEAD/LIST the header is ignored and never authorizes a read.

### 3.9 Enforcement on mutations (publication guard)

[ARCH] Publishing a PUT/COPY, completing multipart, applying a relevant metadata change or deleting a key/version requires active lock state, the current namespace epoch, matching owner/session and the current fencing counter again (MVP §7 L568). [ARCH] Concurrent writes to one key serialize at the publication point, with conditional requests checked transactionally (MVP §9 L601). [ARCH] When another session owns the object, conflicting S3 mutations get a documented retryable S3-compatible conflict response; an existing lock is never ignored because the client lacks extension support (MVP §7 L564). [ARCH] All entry points, including direct endpoints, RDMA, bulk jobs, local CLI and future file gateways, obey the same checks (MVP §7 L568).

**Guarded operations** [PROPOSED] (realising "relevant metadata change", OD-LK-06):

| Operation | Identity checked | Writer-lock guard | Notes |
|---|---|---|---|
| PutObject, cuObject PUT | target | at admission (early reject) and at publication | [ARCH] early check (MKT §6 L230) |
| CopyObject | destination only | admission and publication | source reads are never lock-guarded; [ARCH] ordinary source-read, destination-write, namespace, quota, lock and retention rules apply (MVP §9 L590) |
| CreateMultipartUpload, UploadPart, UploadPartCopy | target | admission only; the upload record pins `WriterFenceRef` | [ARCH] pin writer fence (MVP §9 L592) |
| CompleteMultipartUpload | target | publication; pinned fence must still be current | [ARCH] (MVP §7 L568) |
| AbortMultipartUpload | target | not guarded; reclaims staging only | [ARCH] abort reclaims unreferenced staging (MVP §9 L599) |
| DeleteObject (delete marker or version) | target | publication | [ARCH] (MVP §7 L568) |
| DeleteObjects item | each key | per-key publication | [ARCH] per-object checks (MVP §7 L522) |
| PutObjectTagging, DeleteObjectTagging, ACL/security-descriptor change, rich metadata PATCH | target | publication | [PROPOSED] relevant metadata change |
| CP-004 lifecycle action, CP-003 bulk item, CP-008 `OutputWriter`/`MutationProposal` | target/destination | publication; lifecycle defers instead of failing | [ARCH] (CPD §3 L117; MVP §20 L1494) |
| PutObjectRetention, PutObjectLegalHold | - | **not** writer-lock guarded; protection guard only | [PROPOSED] (OD-LK-06) |
| GET, HEAD, LIST, Get* Object Lock reads | - | never guarded | [ARCH] readers proceed (MVP §7 L560) |

**Decision table** (`writer::evaluate_publish_guard`) [PROPOSED], evaluated in order inside the publication transaction:

| # | Lock record | Token for this identity | Match | Effective policy | Outcome | Code | Retry class (SEAM-20) |
|---|---|---|---|---|---|---|---|
| 1 | any | any | namespace not active or epoch ≠ pinned | any | reject | `LK_NAMESPACE_EPOCH_STALE` | not retryable as is |
| 2 | none / released | none | - | `off` or `optional` | allow, `published_under = None` | - | - |
| 3 | none / released | none | - | `required` | reject | `LK_LOCK_REQUIRED` | not retryable without acquire |
| 4 | none / released | present | - | any | reject | `LK_FENCED` | not retryable |
| 5 | active (workflow) | none | - | any | reject | `LK_LOCK_HELD` | retryable conflict |
| 6 | active (workflow) | present | principal ≠ owner | any | reject (indistinguishable from #5) | `LK_LOCK_HELD` | retryable conflict |
| 7 | active (workflow) | present | session or counter ≠ record | any | reject | `LK_FENCED` | not retryable |
| 8 | active (workflow) | present | token epoch or `acquired_epoch` ≠ current | any | reject | `LK_NAMESPACE_EPOCH_STALE` | reconcile first |
| 9 | active (workflow) | present | all equal | any | allow; set `published_under`, `last_published_generation` | - | - |
| 10 | active (operation) | any | other operation | any | reject | `LK_OPERATION_IN_PROGRESS` | retryable |
| 11 | orphaned | any | - | any | reject | `LK_LOCK_ORPHANED` | non-owner retry later; owner reconciles |
| 12 | recovery-blocked | any | - | any | reject | `LK_LOCK_RECOVERY_BLOCKED` | not retryable until reconciled |
| 13 | unknown state/format | any | - | any | reject | `LK_UNSUPPORTED_RECORD` | not retryable |

[ARCH] Cross-namespace attempts on locks fail without disclosing foreign names, contents or metadata (MVP §18 L1298), and errors redact foreign resources (ADMIN §3 L102). [PROPOSED] To realise that, authorization is evaluated before the lock guard, so an unauthorized caller learns nothing about lock existence. [PROPOSED] S3 mapping (final in SEAM-07/SEAM-20, OD-LK-02): each row renders the SEAM-20 §3.20 default of its code's SEAM-20 §3.6 kind, and LK requests no per-code S3 override: rows 5, 6, 10, 11 (`lock_conflict`) → HTTP 409 `OperationAborted`; rows 4, 7 (`LK_FENCED`, `fenced`) → 409 `OperationAborted`; rows 1, 8 (`LK_NAMESPACE_EPOCH_STALE`, `stale_generation`) → 503 `ServiceUnavailable`; row 12 (`LK_LOCK_RECOVERY_BLOCKED`, `state_conflict`) → 400 `InvalidRequest`; row 13 (`LK_UNSUPPORTED_RECORD`, `unsupported_feature`) → 501 `NotImplemented`; row 3 (`LK_LOCK_REQUIRED`, `precondition_required`) → 403 `AccessDenied`. In every row the header carries only the registered `LK_*` code name and is sent only when the compatibility manifest lists that code (SEAM-20 §3.20; SEAM-07 §3.22); the retry class comes from the code's SEAM-20 registration, never from a free-form header value.

```rust
// crates/nv-stx-locks/src/writer.rs  [PROPOSED]
pub struct PublishGuardInput<'a> {
    pub identity: &'a LockIdentity,
    pub principal: &'a PrincipalId,
    pub pinned: &'a FenceSet,
    pub presented: &'a [VerifiedLockToken],   // steps 1-6 of §3.8 already passed
    pub op: GuardedOp,
}
/// Read inside the publication transaction under the shared guard (§3.14.3).
pub struct PublishGuardView<'a> {
    pub lock: Option<&'a WriterLockRecord>,
    pub namespace: &'a NamespaceFenceRecord,
    pub policy: &'a EffectiveLockPolicy,
}
pub enum PublishGuardOutcome {
    Unlocked,
    Locked { fence: WriterFenceRef },   // written to version.published_under
}
pub fn evaluate_publish_guard(i: &PublishGuardInput<'_>, v: &PublishGuardView<'_>)
    -> Result<PublishGuardOutcome, LkError>;
```

**Multipart on a held object** [PROPOSED]: initiate and parts require the owner's valid token when the key is locked (early rejection saves staging, MVP §7 L568 "staging can proceed only within authorized budgets"); the upload record pins `WriterFenceRef`; completion requires the pinned fence to equal the current record (rows 7-9). An upload initiated while unlocked, followed by another session acquiring the lock, cannot complete (row 5). Parts and completion may arrive through different nv-stx-lb members (MVP §12 L830).

**Ambiguous outcomes**: [ARCH] retrying a write after an ambiguous outcome reconciles upload/commit identity and locks before replay, never blindly duplicating the mutation (MVP §12 L971). [PROPOSED] The owner's in-doubt publication is identified by its SEAM-05 `CommitId` and resolved with SEAM-05 `reconcile(commit_id)` (SEAM-05 §3.25) before release or retry; reconcile (§3.11) reports the resolved commits.

### 3.10 Writer-lock policy

[ARCH] Policy may be set at namespace, bucket and prefix roots and is inherited within the namespace; a child cannot turn off a mandatory inherited lock policy; prefix-policy changes have a committed generation and coordinate with in-flight publication; policy controls explicit workflow locking only and never disables ordinary mutation consistency or retention (MVP §7 L566). [ARCH] All three resource levels use the same policy-generation authority (COV §2 L69). [ARCH] Routes: `GET/PATCH N/writer-lock-policy`, `B/writer-lock-policy`, bucket `/prefix-lock-policies` (ADMIN §9.2 L281).

`schemas/records/lk/lock-policy.v1` (SEAM-03 namespace family `0x0C` LockPolicy, tuple `scope_kind`, `scope_id`, `prefix`, SEAM-03 §3.4.4) [PROPOSED]:

| Field | Type | Default | Rule |
|---|---|---|---|
| `scope` | `Namespace` \| `Bucket(BucketId)` \| `Prefix(BucketId, exact_prefix bytes)` | - | prefix is an exact byte prefix, not a path |
| `mode` | `off` \| `optional` \| `required` | namespace root: `optional` | `off`: acquire refused under this scope (existing locks still enforced); `optional`: locks may be acquired, unlocked writes allowed while no lock exists; `required`: every guarded mutation needs a matching token. The architecture defines only inherited, mandatory-cannot-be-turned-off workflow-lock policy (MVP §7 L566); whether a `required` mode that rejects unlocked writes from standard clients exists is OD-LK-21 |
| `inheritance` | `overridable` \| `mandatory` | `overridable` | `mandatory` sets a floor for every descendant |
| `heartbeat_interval_ms` | `{default, min, max}` u32 | `{10_000, 1_000, 300_000}` | descendants stay within a mandatory parent's bounds |
| `orphan_after_ms` | u32 | `60_000` | ≥ 3 × the chosen interval, ≤ 3_600_000 |
| `generation` | `LockPolicyGeneration` | - | the namespace-wide sequence after the change |
| `revision` | ETag | - | `If-Match` required on PATCH (ADMIN §3 L100) |

**Effective policy** [PROPOSED] for identity `(bucket, key)`: chain = namespace root, bucket policy, then every configured prefix policy of that bucket whose prefix is a byte prefix of `key`, ordered by prefix length. Walk the chain; a node with `inheritance=overridable` replaces the current value; a node below a `mandatory` ancestor is clamped so that `mode` is not weaker (`off < optional < required`) and timing bounds stay inside the ancestor's bounds. A PATCH that would be clamped is rejected with `LK_POLICY_VIOLATION` rather than silently clamped. Limits: ≤ 1,024 prefix policies per bucket; evaluation cached by `LockPolicyGeneration` and invalidated on change.

**Change protocol**: [ARCH] prefix-policy changes have a committed generation and coordinate with in-flight publication (MVP §7 L566), and policy updates conflict with publication through a shared locking or compare-and-swap guard (MVP §6 L498). [PROPOSED] Each change commits `LockPolicyGeneration + 1` in the same transaction as the policy record; publications re-evaluate under the new policy (§3.4); the guard mechanism is OD-LK-04. A change never releases or breaks existing locks; a change to `off` leaves existing locks enforced until released.

### 3.11 Heartbeat, orphan detection, reconcile and break

[ARCH] Lost contact moves a persistent workflow lock to orphaned/uncertain; it is never released on heartbeat timeout alone; resolution is owner-operation recovery or an explicit break with scoped authority, a new fencing counter and an audit event; an orphaned owner cannot reactivate by reconnecting or heartbeating (MVP §7 L570). [ARCH] Debugger breakpoints do not suspend distributed leases (MVP §3 L252; PDE §5 L119).

**Orphan detection by observation** [PROPOSED]. Cross-node wall-clock comparison is never used:

1. The sweeper for a namespace runs as one fenced durable job (EXT job lease, CPD §2 L71); a superseded sweeper's writes fail its lease fence.
2. It pages through active workflow locks (≤ 1,000 records per page, via SEAM-03 namespace family `0x18` WriterLockStateIndex `(state, bucket_id, key)`, which SEAM-03 writes in the same transaction as every WriterLock `0x12` state change, SEAM-03 §3.4.4), recording `(identity, heartbeat_seq, record_revision, observed_at_mono)` using its own `CLOCK_BOOTTIME`.
3. If the same `heartbeat_seq` is observed for at least `orphan_after_ms` of local elapsed time, it commits `active → orphaned` with a CAS on `heartbeat_seq` and `record_revision`.
4. A sweeper restart discards observations and starts again (delays orphaning; never early).
5. Sweep period: `heartbeat_interval_ms / 2`, bounded by the job budget (SEAM-21).

**Heartbeat** request carries the token; response returns `{state, heartbeat_seq, next_due_ms, lock_token?}`, where `lock_token` is present only when the token was re-sealed under the current ring key or re-issued before expiry (§3.8). [PROPOSED] Heartbeats are not individually audited; the orphaned transition is.

**Reconcile** [PROPOSED]: `action = reactivate | resolve_and_release`. The kernel finds the in-doubt publication attempts of this lock: the SEAM-05 candidates (`CommitId`s) whose pinned `WriterFenceRef` carries this lock's current counter, plus the `commit_id` of an operation lock. It resolves each with SEAM-05 `reconcile(commit_id)` (SEAM-05 §3.25) to `Committed` or `Abandoned`, waiting while the result is `InProgress`; abandoned staging is reclaimed by IO/CP-017. `reactivate` requires the owner principal and either the old token or `acknowledge_head` equal to the current head generation; it returns a new session and token with counter + 1, so any pre-orphan in-flight I/O is fenced. Response lists `resolved_operations: [{commit_id, outcome}]`.

**Administrative break** [ARCH] needs scoped authority and emits an audit event (MVP §7 L570); [PROPOSED] it requires `expected_fencing_counter` and `reason` (≤ 1 KiB), and is refused while the namespace-fence record is `promoting` (§3.17).

### 3.12 Release, idempotent crash recovery and tombstones

[ARCH] Release a successful workflow lock only after its committed version is durable and visible; a crash during release is idempotently recoverable (MVP §7 L570). [PROPOSED] Rules:

1. Release is one transaction: token must match; if a publication attempt under this counter is in doubt, release returns `LK_OPERATION_IN_DOUBT` (retryable) until the owner resolves its `CommitId` with SEAM-05 `reconcile(commit_id)`.
2. On success the record becomes a `released` tombstone keeping `fencing_counter`, `release.kind=owner` and `last_published_generation`; the response returns that generation so the client learns what is durable.
3. A retry with the same idempotency key, or with the same token against a tombstone whose counter and session match, returns the original success.
4. Tombstones are kept for `max(7 days, longest internal capability TTL)` (OD-LK-19). Tombstone GC runs in the sweeper job and, in the same transaction, raises the namespace record `lock_counter_floor` to at least the deleted counter, so a later acquire of that identity starts above every counter ever issued.

### 3.13 Writer-lock management operations

[ARCH] Versioned acquire, inspect, heartbeat, release and administrative-break operations exist under the namespace management API (MVP §7 L564); ADMIN adds list and reconcile (ADMIN §9.2 L281). [ARCH] Management URLs avoid raw S3 keys; opaque scope-bound references are used (ADMIN §9.1 L271). [PROPOSED] Paths use `N = /v1/namespaces/{namespace_id}` (ADMIN §9.1 L269); route naming and OpenAPI belong to SEAM-17; `lock_ref` is SEAM-17's opaque scope-bound reference encoding `(bucket_id, exact key)`, which conveys identity only.

| Operation [PROPOSED] | Route | Request | Response | Errors |
|---|---|---|---|---|
| list | `GET N/writer-locks?bucket_id&prefix&state&owner&page_size&cursor` | - | page of inspect views (no tokens) | 403 |
| acquire | `POST N/writer-locks` + `Idempotency-Key` | `{bucket_id, key:{encoding:"base64",value}, client_session_label?, heartbeat_interval_ms?, expected_head?: {internal_generation}\|{absent:true}}` | 201 `{lock_ref, state:"active", fencing_counter, namespace_epoch, lock_token, base:{internal_generation, version_id}\|{absent:true}, heartbeat_interval_ms, orphan_after_ms, policy_generation, revision}` | 409 held/orphaned/recovery-blocked, 412 expected_head, 403, 503 |
| inspect | `GET N/writer-locks/{lock_ref}` | - | `{state, kind, owner_principal, client_session_label, fencing_counter, acquired_epoch, base_generation, last_published_generation, heartbeat_interval_ms, orphan_after_ms, next_due_hint, orphan_reason?, recovery?, revision}` | 403, 404 |
| heartbeat | `POST .../{lock_ref}/heartbeat` + token header | - | `{state, heartbeat_seq, next_due_ms, lock_token?}` (`lock_token` only on re-seal or re-issue, §3.8) | 409 orphaned/fenced/epoch-stale |
| release | `POST .../{lock_ref}/release` + token + `Idempotency-Key` | - | `{state:"released", fencing_counter, last_published_generation}` | 409 in-doubt/fenced |
| reconcile | `POST .../{lock_ref}/reconcile` + `Idempotency-Key` | `{action:"reactivate"\|"resolve_and_release", acknowledge_head?, reason}` (+ old token if held) | `{state, fencing_counter, lock_token?, resolved_operations:[{commit_id, outcome: "committed"\|"abandoned"}]}` (`commit_id` is the SEAM-05 `CommitId`) | 403, 409 |
| administrative-break | `POST .../{lock_ref}/administrative-break` + `Idempotency-Key` | `{expected_fencing_counter, reason, ticket_ref?}` | `{state:"released", fencing_counter, audit_event_id}` | 403, 409 counter mismatch |
| transfer | `POST .../{lock_ref}/transfer` + token + `Idempotency-Key` | `{to_principal, client_session_label?}` | `{fencing_counter, lock_token}` usable only by `to_principal` | 403, 409 (OD-LK-11) |

[ARCH] There is no PATCH of lock owner or retain-until metadata (ADMIN §9.2 L281). [ARCH] `locks` and `retention` are among the proposed `nv-stxctl` command groups; no `writer-locks`, `lock-policy` or `time` group is named (MVP §15 L1077). [PROPOSED] Proposed `nv-stxctl` verbs inside those groups (SEAM-17 §3.24.2 owns final names): `nv-stxctl locks {list|acquire|inspect|heartbeat|release|reconcile|break|transfer}`, `nv-stxctl locks policy {get|set}`, and for the `S/time-*` and `N/retention-status` routes `nv-stxctl retention time {status|policy|verify}`.

**Acquire and publish sequence** [PROPOSED]:

```mermaid
sequenceDiagram
    participant C as Lock-aware client
    participant M as nv-stx-agent management host
    participant H as HAProxy
    participant L as nv-stx-lb
    participant S as nv-stx-storage kernel
    participant T as TiKV/PD via CP-019
    C->>M: POST N/writer-locks (bucket_id, key, Idempotency-Key)
    M->>T: txn: guard head + policy + namespace fence, write lock active (counter c), outbox lock.changed (acquired)
    T-->>M: committed
    M-->>C: 201 lock_ref, lock_token, counter c, base generation
    C->>H: PUT key, SigV4 SignedHeaders include x-nv-stx-lock-token
    H->>L: TCP connection (no affinity)
    L->>L: SigV4, signed-header and plaintext-header namespace checks (§3.8 steps 1-3)
    L->>S: normalized PUT + presented token (SEAM-08)
    S->>S: open token with namespace lock-token ring key (§3.8 steps 4-6)
    S->>S: pin FenceSet, stage and protect data (SEAM-05)
    S->>T: publication txn: guard lock record, rows 1-13, head + version + published_under + outbox
    T-->>S: committed
    S-->>L: success
    L-->>C: 200
    C->>M: POST .../release (token)
    M->>T: txn: lock -> released tombstone (counter c kept)
```

**Stale owner sequence**: [ARCH] scenario and outcome (MVP §18 L1303; MVP §7 L570); [PROPOSED] message detail:

```mermaid
sequenceDiagram
    participant A as Owner A (paused or partitioned)
    participant M as Management host
    participant S as nv-stx-storage kernel
    participant T as TiKV/PD
    participant B as Client B
    Note over A: holds token (counter c), PUT staged
    S->>T: sweeper sees unchanged heartbeat_seq for orphan_after
    S->>T: txn: active -> orphaned (audit)
    B->>M: administrative-break(expected c) by authorized operator
    M->>T: txn: orphaned -> released (counter c+1, audit)
    B->>M: acquire
    M->>T: txn: released -> active (counter c+2, base = latest head)
    A->>S: resumes, publication with counter c
    S->>T: publication txn reads counter c+2
    S-->>A: LK_FENCED; staged buffers released only after DMA completion or fencing (SEAM-09)
```

### 3.14 S3 Object Lock

#### 3.14.1 Records

[ARCH] Retention and hold state are stored beside the immutable version in its private metadata authority (MVP §7 L550); the version record holds retention mode/date, legal hold and lock generation (MVP §6 L474). [ARCH] The shared catalog does not contain object-lock state (MVP §6 L424).

[ARCH] (advisory) Location, protection, pin and generation state is keyed by immutable namespace-owned record IDs (MVP §23 L1764); [PROPOSED] version protection is therefore keyed by the internal generation ID of MVP §6 L474, never by the public `versionId` alias (MVP §6 L494) or a content fingerprint.

`schemas/records/lk/bucket-object-lock-config.v1` (stored in the namespace-private bucket record of MVP §6 L472, SEAM-03 namespace family `0x03` BucketRecord, not in the shared infrastructure catalog, which holds no object-lock state, MVP §6 L424; byte layout SEAM-03) [PROPOSED]:

| Field | Type | Rule | Tag |
|---|---|---|---|
| `object_lock_enabled` | bool | once true, never false | [ARCH] (MVP §7 L548) |
| `versioning_required` | derived | lock enabled ⇒ versioning `Enabled`; suspension rejected | [ARCH] (MVP §7 L548) |
| `default_retention` | `Option<{mode: Governance\|Compliance, period: Days(u32)\|Years(u32)}>` | exactly one period unit; bounds per OD-LK-18 | [ARCH] default mode/duration (MVP §7 L540) |
| `config_generation` | `BucketLockConfigGeneration` | +1 per change | [PROPOSED] |
| `enabled_at` | `UnixMillis` + `TimeQuality` | informational | [PROPOSED] |

[PROPOSED] (0.5, D37 step 2a) **Moved to the versioning/lock provider.** The operator's directives of 3 November 2026 move S3 Object Lock, with S3-visible versioning, to a provider (D37 plan §5a, #545). Core no longer stores `version-protection.v1`. The ObjectVersion record carries the provider's own encoding of the retention, legal-hold, protection-generation and lock-configuration rows below as an opaque SEAM-02 §3.13d `ProviderAttachment` (SEAM-03 0.20 R5, field 64), absent when no such provider is bound. `published_under` is the exception: the writer-lock fence stays core (writer locks and fencing stay core, XO ruling of 3 November 2026) and is an immutable core row of the ObjectVersion record (SEAM-03 §3.6, field 20 reserved). The table below is kept as the provider's starting point, not as a core record; the rest of §3.14 (operations, the destructive guard's sequencing and the INV-LK retention rows) is re-homed in D37 step 2b (SEAM-05 `destructive_gate`, the SEAM-16 provider class). Until then no code path in core reads or writes these rows.

`schemas/records/lk/version-protection.v1` (moved to the provider, 0.5; fields of the object-version record, SEAM-03 namespace family `0x11` ObjectVersion) [PROPOSED]:

| Field | Type | Rule | Tag |
|---|---|---|---|
| `retention` | `Option<{mode, retain_until: UnixMillis, source: BucketDefault{config_generation} \| Explicit}>` | `retain_until` is absolute and survives backup/restore unchanged | [ARCH] explicit per-version dates; no timer restart on restore (MVP §7 L540, L556) |
| `legal_hold` | `{status: On\|Off, changed_at, change_audit_ref}` | no expiry | [ARCH] (MVP §7 L546) |
| `protection_generation` | `ProtectionGeneration` | +1 per retention/hold change | [PROPOSED] |
| `published_under` | `Option<WriterFenceRef>` | lock generation of the publication | [ARCH] lock generation (MVP §6 L474); [PROPOSED] shape |
| `bucket_lock_config_generation` | `Option<BucketLockConfigGeneration>` | config applied at publication | [PROPOSED] |

Delete markers carry no retention or legal hold [PROPOSED; confirm against the reference matrix, OD-LK-12].

#### 3.14.2 Operations

[ARCH] Implement `PutObjectLockConfiguration`, `GetObjectLockConfiguration`, `PutObjectRetention`, `GetObjectRetention`, `PutObjectLegalHold`, `GetObjectLegalHold`; lock-enabled bucket creation, default mode/duration, explicit per-version retain-until, legal hold `ON`/`OFF`, and the applicable upload/HEAD/GET headers, permissions and checksum rules; validate each against a pinned HyperStore reference release and ordinary S3 clients (MVP §7 L540). [ARCH] Unsupported current AWS event/variable-retention fields are rejected explicitly (MVP §7 L556). Header parsing and XML belong to SEAM-07; AWS action names below are evaluated by SEAM-14.

| Operation | Authorization (SEAM-14) | LK semantics [PROPOSED unless tagged] |
|---|---|---|
| CreateBucket with object lock enabled | create bucket | sets `object_lock_enabled=true` and versioning `Enabled` atomically [ARCH] (MVP §7 L548) |
| PutObjectLockConfiguration | `s3:PutBucketObjectLockConfiguration` | `object_lock_enabled` may only go false→true (enabling on an existing bucket follows the reference matrix, OD-LK-12); replace `default_retention`; `config_generation + 1`; affects future publications only; audit `lk.object_lock_config.changed` |
| GetObjectLockConfiguration | `s3:GetBucketObjectLockConfiguration` | returns current config |
| PutObject / CopyObject / CreateMultipartUpload with lock headers (multipart: the headers are given at initiation, recorded on the upload record and applied at the CompleteMultipartUpload publication; CompleteMultipartUpload itself carries no lock headers) | `s3:PutObjectRetention` / `s3:PutObjectLegalHold` in addition to write | explicit mode and retain-until must both be present or both absent; retain-until must be later than `qualified.upper` (§3.15), checked early at admission and again at publication; behaviour when a multipart retain-until has passed by completion follows the reference matrix (OD-LK-12); otherwise bucket default applies; computed atomically in the publication transaction [ARCH] (MVP §7 L550); a COPY never inherits source protection implicitly (aligned with MVP §10 L657) |
| PutObjectRetention | `s3:PutObjectRetention` (+ `s3:BypassGovernanceRetention` and header when weakening governance) | change table below; `protection_generation + 1`; outbox protection event; audit |
| GetObjectRetention | `s3:GetObjectRetention` | returns mode/retain-until |
| PutObjectLegalHold | `s3:PutObjectLegalHold` | set `ON`/`OFF`; removal needs this specific authorization, never bypass [ARCH] (MVP §7 L546) |
| GetObjectLegalHold | `s3:GetObjectLegalHold` | returns status |
| HEAD / GET | read + retention/legal-hold read permissions | protection headers returned per the reference matrix |
| PutBucketVersioning (suspend) on lock bucket | - | rejected `LK_OBJECT_LOCK_IRREVERSIBLE` [ARCH] (MVP §7 L548) |

**Retention change rules** (`retention::evaluate_retention_change`):

| Current (evaluated with qualified time) | Requested | Allowed when | Tag |
|---|---|---|---|
| none or expired | `GOVERNANCE`/`COMPLIANCE`, date > `qualified.upper` | `s3:PutObjectRetention` | [PROPOSED] |
| `GOVERNANCE d1` active | `GOVERNANCE d2 ≥ d1` | `s3:PutObjectRetention` | [PROPOSED] extension |
| `GOVERNANCE d1` active | `d2 < d1`, removal | `s3:PutObjectRetention` + `s3:BypassGovernanceRetention` + exact header `x-amz-bypass-governance-retention: true` | [ARCH] (MVP §7 L544) |
| `GOVERNANCE d1` active | `COMPLIANCE d2 ≥ d1` | `s3:PutObjectRetention` (bypass need per reference matrix) | [PROPOSED] (OD-LK-12) |
| `COMPLIANCE d1` active | `COMPLIANCE d2 ≥ d1` | `s3:PutObjectRetention` | [ARCH] extension allowed (MVP §7 L545) |
| `COMPLIANCE d1` active | shorter date, `GOVERNANCE`, removal | never, for any API, CLI, administrator, break-glass or recovery path | [ARCH] (MVP §7 L545; MVP §15 L1071; ADMIN §9.4 L320) |
| any, time unqualified | change whose validity needs "now" | `LK_TIME_UNQUALIFIED` (retryable) | [PROPOSED] (OD-LK-07) |
| any, time unqualified | pure extension (`d2 ≥ d1`, same or stronger mode) or legal hold change | allowed (no "now" needed) | [PROPOSED] |

**Destructive decision** (`retention::evaluate_destructive_guard`). The expiry verdict is computed first [PROPOSED]: `Expired` iff time is qualified, the cached `RetentionExpiryBlock` view is younger than `block_view_max_age_ms` and inactive, and `qualified.lower ≥ retain_until`; `Active` iff those time conditions hold and `qualified.lower < retain_until`; `Indeterminate` otherwise (time unqualified, block active or block view too old).

| Condition (first match wins) | Permanent version delete / DeleteObjects item / lifecycle expiry / teardown item / GC retirement / admin destroy | Tag |
|---|---|---|
| namespace `protection_state = uncertain` | deny `LK_PROTECTION_UNCERTAIN` | [ARCH] (MVP §14 L1013) |
| legal hold `On` | deny `LK_LEGAL_HOLD_ACTIVE` (bypass irrelevant) | [ARCH] (MVP §7 L546) |
| no retention | allow (subject to writer-lock guard and authorization) | - |
| `GOVERNANCE`, S3 path (version delete or DeleteObjects item) with delete permission + `s3:BypassGovernanceRetention` + exact header | allow without consulting time: a bypass deletion is not expiry-based | [ARCH] (MVP §7 L544); [PROPOSED] no time needed |
| verdict `Indeterminate` | deny `LK_EXPIRY_BLOCKED`; lifecycle, GC and teardown defer and report lag | [ARCH] (MVP §7 L552; CPD §3 L117) |
| `COMPLIANCE`, verdict `Active` | deny `LK_COMPLIANCE_IMMUTABLE` | [ARCH] (MVP §7 L545) |
| `GOVERNANCE`, verdict `Active` | S3 paths: deny `LK_BYPASS_NOT_PERMITTED` when only one of bypass permission and header is present, otherwise `LK_RETENTION_ACTIVE`; lifecycle, GC, teardown and admin destroy never bypass: deny `LK_RETENTION_ACTIVE` and re-evaluate after `retain_until` | [ARCH] (MVP §7 L544); [PROPOSED] automated and administrative paths never bypass |
| verdict `Expired` | allow (subject to writer-lock guard and authorization) | [PROPOSED] rule; [ARCH] qualified time required (MVP §7 L552) |

[ARCH] A retained version stays protected when a new version or delete marker is created at the same key; only a key-wide writer lock blocks those concurrent mutations (MVP §7 L548). [ARCH] A retained manifest and every chunk it references stay pinned, including chunks shared with other versions in that namespace (MVP §7 L550; CPD §4 L149). [ARCH] Retention-aware relocation replaces redundant copies only after verified replacement protection is durable (MVP §7 L550; MVP §6 L442).

#### 3.14.3 One concurrency protocol for protection

[ARCH] Every version deletion, bulk delete, lifecycle expiry, namespace teardown, GC decision and destructive administration path checks current protection through the same concurrency protocol used by retention updates; cached delete permission is insufficient (MVP §7 L550). [ARCH] Authorization and conditional validation share a locking or compare-and-swap guard; snapshot reads alone allow write skew (MVP §6 L498). [PROPOSED] LK states the logical guard sets; SEAM-03 maps them to TiKV mechanisms (OD-LK-04).

| Transaction | Writes (LK-relevant) | Shared guard (must conflict with concurrent writers of) | Tag |
|---|---|---|---|
| Publication (SEAM-05) | head, version incl. protection, outbox | writer-lock record of the identity; `LockPolicyGeneration`; bucket lock config; namespace fence record | [ARCH] (MVP §7 L568; MVP §9 L596) |
| Acquire / transfer / reconcile / break, sweeper orphaning, restore recovery-blocking | writer-lock record (`0x12`, with its `0x18` index), outbox `lock.changed` (§3.18) | head of the identity; `LockPolicyGeneration`; namespace fence record | [ARCH] shared conflict guards (MVP §7 L568) |
| Retention / legal-hold change | version record (protection fields), outbox `object.retention-changed` / `object.legal-hold-changed` (`ProtectionChangeEvent`, §3.18) | namespace fence record | [ARCH] (MVP §7 L550) |
| Version delete, DeleteObjects item, lifecycle expiry, teardown item | version record (tombstone), head, outbox (SEAM-05 classes `object.version-deleted` / `object.delete-marker`) | writer-lock record; namespace fence record | [ARCH] (MVP §7 L550) |
| GC retirement (CP-017 proposal, kernel commit) | version reachability state → retiring | version record (same key as protection) | [ARCH] atomic check before retiring (MVP §10 L748) |
| Lock-policy change | policy record (`0x0C`), `LockPolicyGeneration` | - | [ARCH] (MVP §7 L566) |
| Namespace epoch advance, `fence_state` or `protection_state` change | namespace fence record (`0x0F`), outbox `namespace.fence-changed` (SEAM-03 §3.6.6 class registry; §3.18) | - | [ARCH] (MVP §7 L572) |

[PROPOSED] Retention change and destructive transactions both write the same version record, so they conflict on one key without an extra guard; this is "the same concurrency protocol". SEAM-03 confirms in M0 that the pinned TiKV client reports that write-write conflict (no vendor behaviour is assumed here).

```rust
// crates/nv-stx-locks/src/retention.rs  [PROPOSED]
pub enum Mode { Governance, Compliance }
pub struct Retention { pub mode: Mode, pub retain_until: UnixMillis, pub source: RetentionSource }
pub struct VersionProtection {
    pub retention: Option<Retention>,
    pub legal_hold: LegalHold,
    pub protection_generation: ProtectionGeneration,
    pub published_under: Option<WriterFenceRef>,
    pub bucket_lock_config_generation: Option<BucketLockConfigGeneration>,
}
pub enum DestructivePath { S3VersionDelete { bypass_header: bool }, DeleteObjectsItem { bypass_header: bool },
                           LifecycleExpiry, NamespaceTeardown, GcRetirement, AdminDestroy }
pub struct RetentionAuthz { pub may_delete: bool, pub may_bypass_governance: bool,
                            pub may_put_retention: bool, pub may_put_legal_hold: bool } // from SEAM-14
pub enum ExpiryVerdict { Expired, Active, Indeterminate }   // Indeterminate is never Expired; maps to LK_EXPIRY_BLOCKED

pub fn effective_protection_at_publish(cfg: Option<&BucketObjectLockConfig>,
    explicit: Option<&RetentionRequest>, hold: Option<LegalHoldStatus>,
    now: Result<&QualifiedNow, TimeUnavailable>) -> Result<VersionProtection, LkError>;
pub fn evaluate_retention_change(cur: &VersionProtection, req: &RetentionChange,
    authz: &RetentionAuthz, now: Result<&QualifiedNow, TimeUnavailable>)
    -> Result<VersionProtection, LkError>;
pub fn evaluate_destructive_guard(p: &VersionProtection, ns: &NamespaceFenceRecord,
    path: DestructivePath, authz: &RetentionAuthz,
    now: Result<&QualifiedNow, TimeUnavailable>) -> Result<(), LkError>;
```

#### 3.14.4 Cloudian reference and strict profile

[ARCH] nv-stx implements both observable behaviours, S3 retention/hold semantics and cluster-wide conflicting-writer exclusion, as a functional target (MVP §7 L536). [ARCH] Cloudian Compatible/Certified profiles are distinct from S3 `GOVERNANCE`/`COMPLIANCE`; nv-stx matches the Certified hardening intent (restricting system-level administration, trusted boot/update paths, clock changes and key destruction) and excludes the Compatible-mode destructive escape; no Cloudian certification is conferred (MVP §7 L554). [ARCH] Hardened retention operations are a production security addition; kernel enforcement continues regardless of bucket plugins (MVP §7 L517). [PROPOSED] Product API rules never offer an escape in any profile; `retention_hardening = strict` is a deployment attestation (M2) that the OS-level paths owned by SEAM-19/SEAM-13 (shell clock changes, data-disk formatting, key destruction) are closed (OD-LK-17).

### 3.15 Trusted time and clock rules

[ARCH] Retention expiry uses authenticated bounded-error time and a persisted quorum-backed time policy; rollback, a large forward jump, disagreement or uncertain synchronization prevents expiry-based deletion until resolved; a local timer or the largest timestamp ever observed is not proof of expiry; clock/configuration changes are audited (MVP §7 L552). [ARCH] Routes `GET/PATCH S/time-policy`, `GET S/time-status`, guarded `POST S/time-verifications`, scoped retention-expiry-blocked status; only a qualified time authority establishes usable time; no clock/frontier setter can authorize premature expiry (ADMIN §9.4 L313; COV §2 L67). [ARCH] `ClockQualitySource` feeds the authority but cannot set a retention frontier; accurate PTP is not automatically authenticated, rollback-resistant time; nv-stx runs no competing clock servo (ADMIN §9.7 L364; NVI §2 NVI-08 L67; CPD §4 L180; MKT §9 L451); it supplies bounded observations only (MVP §20 L1540) and retains broker authority (COV §5 L143). [ARCH] Each clock has exactly one owner (MVP §3 L212; NVI §4 L142). [ARCH] Debug stalls do not stop retention clocks (DIST §2.1 L63). [ARCH] In the confidential layer, lease and retention decisions use qualified trusted time; a provider clock must not expire a compliance lock (CONF §8 L337), and lease expiry enforced with qualified time covers cached keys, TLS sessions, background jobs, paused guests and recovery (CONF §5.6 L249). [ARCH] Each selected NVIDIA integration is qualified for trusted-time behaviour (MVP §18 L1360) and tested with inaccurate, stale and discontinuous clock evidence (NVI §6 L176).

#### 3.15.1 Placement [PROPOSED] (OD-LK-08, closed 0.4)

| Component | Host | Role |
|---|---|---|
| `time::Evaluator` (`crates/nv-stx-locks/`) | every `nv-stx-storage` instance | samples admitted authenticated sources (read-only queries, never sets the system clock), maintains local `TimeState`, publishes `NodeTimeStatus`, serves `TrustedTime::now()` to the kernel |
| `time::Evaluator` (same crate) | every `nv-stx-lb` instance, including ingress-only nodes (or, on a node that also runs `nv-stx-storage`, `nv-stx-lb` reads that evaluator's `NodeTimeStatus`/`QualifiedNow` over the local supervisor channel) | serves `TrustedTime` (SEAM-07 §3.6.3 calls it `TrustedClock`) to CP-021 for SigV4 skew, presigned expiry and S3 readiness (SEAM-07 §3.6.3, §3.26). It makes no expiry, retention or lock decision; it reads `TimePolicy`, `TimeFrontier` and `RetentionExpiryBlock` through the read-only CP-019 LB adapter operation `ReadTimeState` (SEAM-03 §3.16; SEAM-08 C2 method 9), which returns the three stored values with their SEAM-03 §3.5 headers for this evaluator to decode (listed edge `nv-stx-locks` → `nv-stx-metadata`), over the C2 channel that nv-stx-lb already uses (nv-stx-lb has no `meta` credential, SEAM-13 §3.20), never raises `TimeFrontier` or `RetentionExpiryBlock`, and reports its `NodeTimeStatus` to the local nv-stx-agent for `S/time-status` |
| `TimePolicy`, `TimeFrontier`, `RetentionExpiryBlock`, `NodeTimeStatus` records | protected infrastructure metadata domain in TiKV via CP-019 (MVP §3 L230; MVP §6 L426): SEAM-03 infrastructure families `0x0F` TimePolicy, `0x16` TimeFrontier, `0x17` RetentionExpiryBlock, `0x18` NodeTimeStatus (SEAM-03 §3.4.5) | quorum-backed policy and alarms (system configuration, not object-lock state). MVP §6 L424 limits the shared catalog to a minimal record list that does not name time policy; SEAM-03 §3.4.5 places these families in the protected infrastructure domain outside that minimal catalog, which answers the record-home part of OD-LK-08 |
| `ClockQualitySource` adapter (SEAM-26) | an `nv-stx-provider@nvi-NN-*` process (for example `nvi-08-firefly`) supervised by nv-stx-agent, never inside the management host (SEAM-26 §3.14, OD-NVP-02; ADMIN §1.1 L44) | the agent forwards its observations to the local evaluator(s) over the authenticated local supervisor channel |
| `S/time-*` routes (SEAM-17) | `nv-stx-agent` management host | read/patch records; start verification jobs |
| ClockServo ownership | the one owner recorded in the SEAM-26 ownership registry (for example Firefly/linuxptp, an OS time daemon or `platform-os`), never nv-stx; SEAM-19 DEP holds the `[time] servo_owner` configuration key, which must match it (SEAM-26 §3.22) | one owner per clock (MVP §3 L212; NVI §4 L142); LK only reads |

#### 3.15.2 Records

`schemas/records/lk/time-policy.v1` [PROPOSED]:

| Field | Type | Default | Notes |
|---|---|---|---|
| `generation` | `TimePolicyGeneration` | - | +1 per PATCH; forces re-qualification |
| `sources` | `[{id, kind, endpoint_ref, trust_anchor_ref}]` | - | `kind` is a closed registry (OD-LK-08, closed 0.4): `nts` (authenticated NTP; counts toward `min_agreeing_sources` only once the NTS client is qualified in M0, so until then a production node stays `Unqualified`, CT-LK-45) and `development_test_clock` (admitted only in development mode, §3.15.6; its values carry `TimeQuality` 3 `TestClock`, so never a production expiry). `ClockQualitySource`, Firefly and PTP are never a `kind` and never count toward `min_agreeing_sources` (step 7, INV-LK-33, INV-LK-34, OD-LK-24); an unknown `kind` is never admitted (INV-LK-47) |
| `min_agreeing_sources` | u8 | 2 (production); 1 allowed only in single-node development | |
| `max_uncertainty_ms` | u32 | 2,000 | half-width of the qualified interval |
| `drift_bound_ppm` | u32 | 100 | uncertainty growth between samples |
| `sample_interval_ms` | u32 | 32,000 | |
| `evidence_max_age_ms` | u32 | 300,000 | |
| `max_forward_step_ms` | u32 | 60,000 | jump vs prediction ⇒ `Blocked(ForwardJump)` |
| `rollback_tolerance_ms` | u32 | 2,000 | vs `TimeFrontier.hwm_lower` |
| `max_peer_disagreement_ms` | u32 | 5,000 | non-overlap beyond this ⇒ cluster block |
| `block_view_max_age_ms` | u32 | 5,000 | freshness of the node's cached block view before an expiry decision |
| `hardening` | `baseline` \| `strict` | `baseline` | §3.14.4 |

`TimeFrontier` = `{hwm_lower: UnixMillis, certified_by: NodeId, generation, test_clock: bool}`; used **only** to detect rollback, never as proof of expiry [ARCH] (MVP §7 L552). `RetentionExpiryBlock` = `{active: bool, alarms: [TimeAlarm], since, raised_by, generation}`: any nv-stx-storage evaluator may raise it (an nv-stx-lb evaluator reports alarms to its nv-stx-agent instead, §3.15.1); only a successful verification job clears it. `NodeTimeStatus` = `{node_id, state, lower, upper, uncertainty_ms, sources_agreeing, last_sample_age_ms, clock_quality: [observation summary], test_clock, policy_generation}`.

#### 3.15.3 State machine

```mermaid
stateDiagram-v2
    [*] --> Unqualified
    Unqualified --> Qualifying: policy loaded, sources reachable
    Qualifying --> Qualified: enough sources intersect, uncertainty within bound, consistent with frontier and peers
    Qualified --> Degraded: uncertainty grows past bound or evidence too old
    Degraded --> Qualified: fresh agreeing samples
    Qualified --> Blocked: rollback, forward jump, source or peer disagreement, discontinuity
    Degraded --> Blocked: same alarms
    Qualifying --> Blocked: same alarms
    Blocked --> Qualifying: S/time-verifications job succeeds (audited)
    Qualified --> Qualifying: time policy generation changed
```

| State | `TrustedTime::now()` | Expiry-based deletion | Time-dependent Object Lock writes | Tag |
|---|---|---|---|---|
| Unqualified, Qualifying, Degraded | `Err(TimeUnavailable)` | blocked | rejected `LK_TIME_UNQUALIFIED` | [ARCH] blocked when uncertain (MVP §7 L552); [PROPOSED] writes (OD-LK-07) |
| Blocked | `Err` | blocked; namespaces report expiry-blocked | rejected | [ARCH] until resolved (MVP §7 L552) |
| Qualified | `Ok(QualifiedNow)` | allowed per §3.14.2 | allowed | [PROPOSED] |

#### 3.15.4 Qualified time computation [PROPOSED]

```rust
// crates/nv-stx-locks/src/time.rs  [PROPOSED]
pub struct QualifiedNow {            // fields private since 0.2: built only by `new`, read through getters
    lower: UnixMillis,               // earliest possible true time
    upper: UnixMillis,               // latest possible true time
    policy_generation: TimePolicyGeneration,
    evidence: TimeEvidenceId,
    node: NodeId,
}
pub trait MonotonicClock: Send + Sync { fn boottime_ns(&self) -> u64; }
pub trait TrustedTime: Send + Sync {
    fn now(&self) -> Result<QualifiedNow, TimeUnavailable>;
    fn status(&self) -> NodeTimeStatus;
}
pub use nv_stx_types::platform::ClockQualityObservation;  // encoding SEAM-02 §3.7a, semantics SEAM-26 §3.22; home per SEAM-01 OD-WS-20 (b) / SEAM-26 OD-NVP-19 (b), no locks -> platform edge
```

**Value types (0.2)** [PROPOSED]. These are the time values other seams carry (SEAM-03 record fields, SEAM-07
§3.6.3, SEAM-22 §3.4). They live in `nv-stx-locks::time` and are pure values: none reads a clock (INV-LK-31,
INV-LK-32).

| Type | Definition | Rules |
|---|---|---|
| `UnixMillis` | `i64` milliseconds since 1970-01-01T00:00:00Z (UTC), totally ordered | `checked_add_ms(u64)` returns `None` on overflow, never a wrap (a caller on the protective side treats `None` as "never", for example a lease end that overflows is possibly live forever); `saturating_ms_until(later)` is `later − self` in ms, or 0 when `later ≤ self` |
| `TimeQuality` | `u8` on the wire: `1` `Qualified` (the instant is a `QualifiedNow.lower`), `2` `Unqualified` (no qualified time was available; the value is informational), `3` `TestClock` (the development test clock, §3.15.6) | `0` and every other code are refused on decode, never defaulted (INV-LK-51). A recorded instant with any quality stays informational (§3.6) and never decides an expiry, lease or retention |
| `TimeEvidenceId` | `NonZeroU64`: the evaluator's qualification round on its node, unique together with `QualifiedNow.node` | `0` refused. A SEAM-06 scalar, not a SEAM-02 ID kind: it is never minted, never a metadata key and never meaningful without the node |
| `QualifiedNow` | the interval `[lower, upper]` with its policy generation, evidence round and node | Built only by `QualifiedNow::new`, which refuses `lower > upper` (`lower == upper` is valid); a deserialised value goes through `new` too. Read through getters |
| `QualifiedNow::definitely_reached(t)` | `lower ≥ t`: true time is certainly at or after `t` | Use for "has it surely been reached": retention expiry (`retain_until`, §3.14.2, INV-LK-35), token expiry (§3.8) |
| `QualifiedNow::definitely_after(t)` | `lower > t`: true time is certainly after `t` | Use where a rule says "passes": SEAM-22 treats a lease as possibly live until `lower` passes `issued_at.upper + ttl` |
| `QualifiedNow::possibly_reached(t)` | `upper ≥ t`: true time may be at or after `t` | Use for "may it already have passed": presigned and admission expiry (SEAM-07 §3.6.3, SEAM-22 `admission_expires`, `expires_at`) and a new retain-until, which must exceed `upper` (`!possibly_reached(date)`) |
| `TimeUnavailable` | `{ state: TimeState }` returned by `TrustedTime::now()` in every state but `Qualified` (§3.15.3 table) | `TimeState` is `Unqualified`, `Qualifying`, `Degraded` or `Blocked(BlockReason)`; `BlockReason` is `Rollback`, `ForwardJump`, `SourceDisagreement`, `PeerDisagreement` or `Discontinuity` (the §3.15.3 alarms; §3.15.4 steps 3, 5, 6 and 8). Callers treat every `TimeUnavailable` the same way (expiry blocked, time-dependent writes rejected with `LK_TIME_UNQUALIFIED`); the state is for status and audit |

**DM-CBE encoding** (SEAM-02 §3.16): `UnixMillis` is an `i64`, `TimeQuality` a `u8`, `TimeEvidenceId` a `u64`.
`QualifiedNow` is an embedded value without a struct header (as `ProfileRef`), 48 bytes in this order: `lower` i64,
`upper` i64, `policy_generation` u64, `evidence` u64, `node` 16 bytes. Decoding re-checks every rule (a zero
generation or evidence, a nil node, `lower > upper` or an unknown `TimeQuality` code is refused with the SEAM-02
decode error, never clamped; INV-LK-51), so every member of a replicated store decides from identical values (SEAM-22 §3.9).

`TrustedTime` lands with the evaluator (WP-M0-18), because `status()` returns the `NodeTimeStatus` record.

**A bed producer of `QualifiedNow` exists only under OD-LK-25 (0.6)** [PROPOSED]. Until the evaluator's
`TrustedClock` producer exists, nv-stx-lb builds `QualifiedNow` values from one interim bed producer, and only there.
That producer is a named exception to rule 8 below, never a relaxation of it:
- **What it is:** the host realtime clock widened by ±1 s, with `TimePolicyGeneration` 1, `TimeEvidenceId` 1 and the
  lb's own node, logged `clock = "system-bed"`.
- **Where it runs:** only in a `bed-file-identity` build whose admission-signers file names a `dev-<id>` trust
  domain.
- **What it serves:** exactly two uses, both on the request head and both reading the same interval: CP-021's SigV4
  skew check (SEAM-07 §3.6.3), and head-time credential validity (SEAM-07 §3.9 binding check 3, `not_after_ms <=
  upper` refuses; and the lb grant cache, which never serves a cached grant at or past its `not_after_ms` measured
  against `upper`). Both only refuse (credential validity at or past `upper`) and never extend anything. It never
  decides a lease, retention, Object Lock, a writer lock or a publication guard, and writes no time record.
- **What a host clock error does:** it moves credential expiry on the bed by at most that error. That is why host
  clock sync is a hard dependency of this exception, enforced before the bed serves (§3.15.6).

No other component builds a `QualifiedNow` from the system clock.

The two comparison primitives are the only way consumer seams should compare an instant with qualified time, so the
protective side is chosen once, here.

`ClockQualityObservation` fields, for reference only (semantics SEAM-26 §3.22, Rust declaration and encoding SEAM-02 §3.7a; this table never overrides them):

| Field | Type | Use by the evaluator |
|---|---|---|
| `clock_id`, `domain` | `String` | which clock and clock domain the observation describes |
| `offset_ns`, `uncertainty_ns` | `i64`, `u64` | [PROPOSED] baseline: may only widen the qualified interval (step 7) |
| `sync_state` | `SyncState` (`Locked`, `Holdover`, `Freerun`, `Unknown`) | [PROPOSED] baseline: informs uncertainty and alarms only; even `Locked` never qualifies time (step 7, OD-LK-24) |
| `discontinuity` | `bool` | raises `Blocked(Discontinuity)` |
| `provenance` | `EvidenceProvenance` | recorded in `NodeTimeStatus.clock_quality` |
| `observed_boottime_ns` | `u64` | anchors the observation to `CLOCK_BOOTTIME` |

1. Each sample from source *s* gives an interval `[t_s - e_s, t_s + e_s]` anchored to `boottime_ns` at receipt (`e_s` from round-trip and source-declared error).
2. Each interval widens by `drift_bound_ppm × elapsed` since its anchor.
3. The qualified interval is the intersection of at least `min_agreeing_sources` intervals; no such intersection ⇒ `Blocked(SourceDisagreement)`.
4. `upper - lower > 2 × max_uncertainty_ms` or newest evidence older than `evidence_max_age_ms` ⇒ `Degraded`.
5. `upper < hwm_lower - rollback_tolerance_ms` ⇒ `Blocked(Rollback)`. A step beyond `max_forward_step_ms` relative to the prediction from the previous qualified interval ⇒ `Blocked(ForwardJump)`.
6. Peer check: overlap with every peer's published interval within `max_peer_disagreement_ms`; otherwise raise `RetentionExpiryBlock`.
7. [ARCH] A `ClockQualitySource` observation cannot set a retention frontier or independently advance retention authority; the trusted-time authority (this evaluator) decides whether its evidence is suitable for leases or retention, and accurate PTP is not automatically authenticated, rollback-resistant time (CPD §4 L180; ADMIN §9.7 L364; NVI §2 NVI-08 L67; NVI §3 L133). [PROPOSED] In the baseline evaluator, observations only widen uncertainty, mark discontinuity or raise an alarm; they never count toward `min_agreeing_sources`, never qualify time and never move `lower` forward. Whether an authenticated clock-quality source may ever count toward qualification is OD-LK-24 (default: not admitted in M1).
8. The system realtime clock is never a source; a realtime discontinuity relative to `boottime` raises `Blocked(Discontinuity)` [PROPOSED]. The one named exception (0.6, OD-LK-25) is the bed-only producer above. It requires a `bed-file-identity` build and a `dev-<id>` trust domain and serves exactly two head-time uses: the lb's SigV4 skew check, and the credential-validity checks that read the same interval (SEAM-07 §3.9 binding check 3; the lb grant cache's `not_after_ms` bound). Both only refuse, credential validity at or past `upper`, and never extend anything; it never decides a lease, retention, Object Lock, a writer lock or a publication guard. A host clock error moves credential expiry on the bed by at most that error, so host clock sync is a hard dependency of the exception (§3.15.6). On any other trust domain the lb refuses it at start and serves nothing: exit 78, `LbConfigError::BedClock`, the SEAM-19 §6 name `DEP_CONFIG_INVALID` (not yet registered in SEAM-20), and an error log naming OD-LK-25 and the refused domain. A build without the feature has no producer, and the lb answers `503`. Nothing falls back to the system clock.
9. A qualified node raises `TimeFrontier.hwm_lower` by CAS at most once per `sample_interval_ms`.

**Expiry rule**: retention is expired only if `qualified.lower ≥ retain_until` and the node's cached `RetentionExpiryBlock` view is younger than `block_view_max_age_ms` and inactive. **Setting rule**: a default-retention date is `qualified.upper + period`; an explicit date must exceed `qualified.upper`. This keeps both decisions on the protective side of the uncertainty interval.

#### 3.15.5 Routes [PROPOSED] (HTTP owned by SEAM-17; `S = /v1/system`, ADMIN §9.1 L269)

| Route | Shape |
|---|---|
| `GET S/time-policy` / `PATCH S/time-policy` (`If-Match`) | `TimePolicy`; PATCH audited; any change sets every node to `Qualifying` |
| `GET S/time-status` | `{policy_generation, cluster_state, expiry_blocked, alarms:[...], hwm_lower, nodes:[NodeTimeStatus]}` |
| `POST S/time-verifications` + `Idempotency-Key` | `{mode: "validate" \| "resynchronize_and_clear", reason}` → 202 operation; clears `RetentionExpiryBlock` only if every node re-qualifies with no alarm; never sets a time or frontier |
| `GET N/retention-status` (scoped retention-expiry-blocked status) | `{expiry_blocked, reasons: ["time_unqualified" \| "time_blocked" \| "protection_uncertain"], since}` |

#### 3.15.6 Development card and test clock

[ARCH] Explicit test-clock scenarios exercise the real clock/uncertainty rules (PDE §5 L125). [PROPOSED] `kind = development_test_clock` is accepted only while the node's development-mode epoch is active; it scripts offset, uncertainty, jumps and rollback; every status and audit record carries `test_clock: true`; frontier records created under it are tagged and discarded at production re-entry (re-entry already requires re-provisioning, COV §3 L81). The fsp01 BF3 has no time sync and boots with a clock more than one year behind (brief §6): with no admitted source the evaluator stays `Unqualified`, which is the expected and testable fail-closed behaviour (CT-LK-26). (0.6) The bed's lb skew check does not use `development_test_clock`. That kind is an evaluator source kind, and nv-stx-lb hosts no `time::Evaluator` yet (OD-LK-08, closed, places one there). Until it does, the lb's interim bed producer is OD-LK-25's (§3.15.4 rule 8). The producer trusts the host clock, so host clock sync is a **hard dependency** of the exception, not an operating note (XO ruling, 5 November 2026): the bed refuses to serve unless the host clock is synced within the producer's uncertainty, that is chrony or ntp reports synced and the offset is under 500 ms; this is checked at launch and re-checked periodically, and the bed refuses on loss of sync, tested both ways. The precheck is owned by the bed launcher (WP-D0-16 P5-3d-5, lane nv-stx2), not by nv-stx-lb; until it lands, a bed run is not trusted. Without it, a host clock error moves the bed's credential expiry by that error, and on fsp01's unsynced clock every signed request is `403 RequestTimeTooSkewed`.

#### 3.15.7 Leases and timers

[ARCH] A timeout never extends existing leases (MVP §3 L278); debugging does not extend leases (MVP §20 L1534). [PROPOSED] Lease and heartbeat durations are measured with `CLOCK_BOOTTIME` on the deciding node (its behaviour across card suspend and debugger pause is qualified in M0 on the pinned BSP, BSP 4.16.0 with kernel 6.8.0-1030-bluefield on fsp01 since 1 November 2026, operator decision D26); absolute expiries exchanged between nodes (for example KMS leases, SEAM-15/SEAM-22) add the sender's qualified uncertainty; unqualified wall time never lengthens a lease.

### 3.16 FreshnessProvider

[ARCH] `FreshnessProvider` baseline = existing metadata quorum, writer epochs, fencing and conservative clock rules; next phase adds nonforking history/read-freshness checks at explicit commit/read hooks (MVP §4 L329). [ARCH] Explicit before-commit/acknowledgement and read-authorization hooks carry object/lock/key-policy generations; the baseline uses no external witness; no second commit protocol inside S3 handlers (MVP §4 L341). [ARCH] It is a proposed greenfield contract (CHECK §Local Anchor Table L152), frozen at the C1 handoff (COV §10 L240). [ARCH] The baseline runs without a witness and the adapter adds no mandatory hop or witness call to the data path (CONF §14 C1 L539).

```rust
// crates/nv-stx-locks/src/freshness.rs  [PROPOSED]
pub struct FreshnessCommitContext<'a> {
    pub ctx: &'a RequestContext,                       // SEAM-02 trusted context
    pub namespace_epoch: NamespaceEpoch,
    pub object: Option<ObjectGenerationRef>,           // identity + new internal generation
    pub writer: Option<&'a WriterFenceRef>,            // lock generation
    pub lock_policy_generation: LockPolicyGeneration,
    pub protection_generation: Option<ProtectionGeneration>,
    pub authz_policy_generation: PolicyGeneration,     // SEAM-14
    pub key_policy_generation: Option<KeyPolicyGeneration>, // SEAM-15
}
pub struct FreshnessReadContext<'a> {
    pub ctx: &'a RequestContext,
    pub namespace_epoch: NamespaceEpoch,
    pub object: Option<ObjectGenerationRef>,
    pub published_under: Option<&'a WriterFenceRef>,      // lock generation of the version read (MVP §6 L474)
    pub current_writer: Option<&'a WriterFenceRef>,       // current lock record fence, when one exists
    pub lock_policy_generation: LockPolicyGeneration,
    pub authz_policy_generation: PolicyGeneration,
    pub key_policy_generation: Option<KeyPolicyGeneration>,
}
/// Only `Baseline` is implementable in M0-M3 (CONF §1.1 L42); the other variants are
/// reserved so the enum is frozen at C1 and are rejected as unimplemented profiles.
pub enum FreshnessProfile {
    Baseline,
    Strict(StrictFreshnessPolicy),               // CONF §8 L332, defined in CONF C4
    Bounded { max_unanchored_ms: u64 },          // CONF §8 L333
}
pub trait FreshnessProvider: Send + Sync + 'static {
    fn profile(&self) -> FreshnessProfile;
    /// After LK/IO guards pass, before the CP-019 commit call. Baseline: no I/O.
    fn before_commit(&self, c: &FreshnessCommitContext<'_>) -> Result<CommitPermit, FreshnessError>;
    /// After commit, before the client acknowledgement. Baseline: no I/O.
    fn before_acknowledge(&self, c: &FreshnessCommitContext<'_>, r: &CommitReceipt)
        -> Result<AckPermit, FreshnessError>;
    /// Before issuing usable read/transfer authority or an authorization decision.
    fn authorize_read(&self, r: &FreshnessReadContext<'_>) -> Result<ReadPermit, FreshnessError>;
}
pub struct BaselineFreshness;   // returns permits bound to the presented generations
```

| Rule | Tag |
|---|---|
| The provider is selected by the namespace security profile; an unknown or unimplemented profile is rejected before any key or data is served | [ARCH] (MVP §4 L333) |
| A hook error prevents the acknowledgement or the read; it never produces success | [ARCH] (MVP §18 L1325) |
| Baseline hooks perform no network I/O, no allocation and no copies | [ARCH] no mandatory hop or witness call (CONF §14 C1 L539); avoid copies and remote calls added merely for an extension point (MVP §4 L343) |
| The provider is chosen once at service initialization and dispatched statically (generic parameter of the kernel publication engine); no per-byte virtual dispatch | [ARCH] choose at initialization, no per-byte virtual dispatch (MVP §4 L343); [PROPOSED] static generic dispatch |
| No plugin RPC or arbitrary code runs inside the metadata transaction; `FreshnessProvider` implementations are trusted core/provider code selected by the namespace profile, never tenant plugins | [ARCH] (MKT §6 L201; MVP §9 L596); [PROPOSED] trusted-provider rule |
| The plugin framework reuses `FreshnessProvider` rather than adding a second commit path | [ARCH] (MKT §3 L125) |
| A baseline deployment needs no witness; absence of the confidential layer never blocks a qualified baseline deployment of nv-stx-lb, nv-stx-storage, nv-stx-kms, nv-stx-agent or nv-stx-verifier, and no freshness witness becomes an implicit M0-M3 dependency | [ARCH] (CONF §1 L15; CONF §1.1 L42) |
| Strict/bounded witness protocol, receipts and outage rules are CONF C4; a future provider declares strict or bounded policy, compare-and-advance history, read authorization and outage rules, and signed old checkpoints alone do not pass | [ARCH] (CONF §8 L330-L335; CONF §1.3 L70; COV §9 L225) |
| Baseline epochs, generations and checkpoints stay anchorable by a future witness; rollback protection needs independently anchored generations and fencing, and periodic anchoring discloses a rollback window | [ARCH] (CONF §8 L330; CONF §2 L95) |
| Object heads, lock epochs and key-policy generations bind to the same consistent recovery state; any read/fencing lease optimization stays valid across pause/resume and qualified time | [ARCH] (CONF §8 L335) |
| Raft replication and encrypted disks do not prove the newest state against replay or clone; admission and token validity never replace the freshness protocol | [ARCH] (CONF §8 L328; CONF §5.3 L210; CONF §5.7 L282) |
| In the confidential PUT path, metadata and lock/fencing state commit under the selected freshness policy and acknowledgement waits for the declared durability conditions | [ARCH] (CONF §5.2 L196) |
| Confidential deployments use `FreshnessProvider` so restoring an old policy snapshot cannot silently revive a revoked release | [ARCH] (MKT §13 L667; CONF §14 C4 L567) |

### 3.17 Namespace epoch, restore, DR promotion and protective hold

[ARCH] Restore one namespace from its own artifacts, keeping ownership and retention state and issuing a new access/fencing generation; restore never reactivates old credentials or writer ownership; unresolved workflow locks stay blocked for recovery (MVP §6 L466). [ARCH] Restore into a fenced staging domain (MVP §14 L1011); restore under a conservative protective hold when the latest protection state is uncertain, prohibit expiry/GC/destructive administration until reconciliation, and an earlier snapshot cannot justify removing a later hold; restores preserve orphaned-lock safety and advance the namespace fencing epoch before re-enabling writes (MVP §14 L1013). [ARCH] DR promotion fences the old authority and advances the epoch before accepting mutations; an async backup cluster is not a lock authority (MVP §7 L572). [ARCH] The kernel, not CP-005, owns source pins, accepted protection/checkpoint state, restoration authority and recovery fencing (MVP §14 L997; MVP §20 L1475, L1498; CPD §3 L123). [ARCH] One namespace is restored through authorized, fenced logical publication without rewinding its neighbours; no raw shared-database snapshot becomes a tenant export (MVP §6 L434; ADMIN §9.4 L318); replayed recovery state cannot revive old credentials or writer ownership, reduce retention or map data into another namespace (MVP §18 L1300); backup pause never manufactures a completed checkpoint (ADMIN §9.4 L317).

`schemas/records/lk/namespace-fence.v1` (namespace authority domain, SEAM-03 namespace family `0x0F` NamespaceFence, SEAM-03 §3.4.4) [PROPOSED]:

| Field | Type | Rule |
|---|---|---|
| `namespace_epoch` | u64 | strictly increasing |
| `fence_state` | `active` \| `suspended` \| `promoting{restore_id}` \| `fenced{successor_ref}` | LK fence sub-state of the SEAM-02 §3.15 namespace lifecycle state (mapping below); SEAM-02 owns the lifecycle and its transitions, SEAM-17 the routes, LK the fence meaning |
| `protection_state` | `reconciled` \| `uncertain{since, restore_id}` | `uncertain` blocks every destructive path (§3.14.2) |
| `lock_token_key_generation` | u32 | `key_id` of the current `Active` key of the namespace `lock-token` ring (SEAM-13 §3.19) |
| `lock_counter_floor` | u64 | §3.12 |
| `epoch_history` | ring of 16 `{epoch, reason, at, actor_audit_ref}` | for audit and diagnostics |
| `revision` | u64 | CAS |

**Fence sub-states and SEAM-02 lifecycle states** [PROPOSED]. `fence_state` refines the SEAM-02 §3.15 state; it adds no lifecycle state of its own:

| `fence_state` | SEAM-02 §3.15 state | S3 and lock mutations | Notes |
|---|---|---|---|
| `active` | `Active` | accepted, subject to every guard | |
| `suspended` | `Suspended` | rejected | suspension advances `NamespaceEpoch` (OD-LK-14) |
| `promoting{restore_id}` | `Restoring` | rejected from the start of promotion until restore step 7 | the former `restoring{restore_id}` sub-state is merged into this one: staging no longer changes `fence_state` (step 1) |
| `fenced{successor_ref}` | `Suspended` with `suspension_reason = dr_fenced` (SEAM-02 §3.15 `NamespaceSuspensionReason`, set by the SEAM-02 DR-fence transition) | rejected | the old authority after a DR promotion elsewhere (SEAM-24 §3.15.3). `reactivate` and restore promotion are refused (`DM_ILLEGAL_TRANSITION`) while the reason is `dr_fenced`, and the namespace leaves it only as SEAM-02 OD-DM-21 allows (default: only through `delete`) [ARCH] returning nodes stay quarantined until reconciled (MVP §17 L1208); no second writer authority without a global quorum (MVP §7 L572) |

In the SEAM-02 states `Provisioning`, `Unavailable`, `Deleting` and `Tombstoned` no S3 or lock mutation is accepted whatever `fence_state` holds (§3.9 row 1: namespace not active).

**Restore promotion steps** (BAK drives; LK enforces) [PROPOSED]:

1. Staging writes only the SEAM-03 `0x31` staging domain; the live namespace keeps serving (SEAM-24 OD-BAK-13 (a), which SEAM-03 also follows); `fence_state` becomes `promoting{restore_id}` when promotion begins, and no S3 or lock mutation is accepted from then until step 7.
2. Every restored workflow or operation lock record: workflow locks in `active`/`orphaned` → `recovery_blocked` with `fencing_counter = restored counter + 2^32`, and `lock_counter_floor` raised by the same `2^32`, so no counter value issued by the old timeline after the backup point can repeat (§3.3); operation locks are cleared (their operations are not resumed).
3. Retention dates, holds, `protection_generation`, lock-policy records with their generations, and the key envelopes protected versions need are restored unchanged [ARCH] (MVP §7 L556).
4. If the backup profile cannot prove the latest protection state (no synchronous protection ledger, MVP §14 L1013), set `protection_state = uncertain`.
5. Request a new namespace `lock-token` ring generation from SEAM-13 (§3.19): one fresh key with a key ID above every earlier one and every previous key `Retired`; record that key ID as `lock_token_key_generation` (pre-restore tokens no longer open).
6. Set `namespace_epoch = max(restored epoch, any known epoch) + 2^32` so that no epoch value used after the backup point can repeat.
7. Commit `fence_state = active` (or `suspended` when SEAM-02 moves the namespace `Restoring → Suspended`) only after steps 2-6 are durable [ARCH] epoch before writes (MVP §14 L1013).
8. `protection_state` returns to `reconciled` only through a reconciliation operation proving the applicable protection; it may add protection, never remove it.

**DR promotion** additionally requires `OldAuthorityFenceEvidence` recorded before step 7 [PROPOSED]. [ARCH] Promotion must fence the old authority (MVP §7 L572), uses independent authority/fencing evidence (ADMIN §9.4 L318), never accepts an unauthenticated takeover (ADMIN §9.4 L320), and break-glass cannot invent a replacement cluster epoch (MVP §15 L1071). An operator's attestation that the old cluster is lost does not by itself fence a partitioned old cluster, so the accepted evidence types are OD-LK-22 (shared with SEAM-24 OD-BAK-19); until OD-LK-22 / OD-BAK-19 is decided, [PROPOSED] the three kinds of SEAM-24 §3.15.3 are accepted (old-cluster acknowledged fence at a stated epoch; independent fencing action such as nv-stx-verifier revocation of the old members' admission plus expiry of their bounded leases; out-of-band isolation evidence), each recorded by an independent authority with a security-administrator approval that is not the requester; operator attestation alone never is.

**Protection ledger** [ARCH]: a profile promising recovery of every acknowledged protection change persists each change synchronously to an independent namespace-private ledger before acknowledging it; otherwise the protection-state RPO is disclosed and uncertain recovery stays fail-closed (MVP §14 L1013). [PROPOSED] LK emits a `ProtectionChangeEvent` (below) in the same transaction as every protection change; in the synchronous profile the kernel waits for SEAM-24's ledger receipt before acknowledging.

### 3.18 Interactions with GC, keys, backup and plugins

| Interaction | Rule | Tag |
|---|---|---|
| CP-017 GC/compaction | proposes only; kernel rechecks reachability, retention and read/upload/backup pins in the authoritative transaction; abandoned-staging recovery and safe reclamation keep working without a lifecycle binding, under kernel reachability and retention guards | [ARCH] (MVP §10 L746; CPD §4 L157; CPD §3 L117; COV §4 L117) |
| Planners and metadata provider | placement, pool, repair and GC planners only propose; the kernel validates ownership, durability, pin/retention state and final authority, and defines authorized transitions, preconditions and fencing with no raw database authority delegated to tenant code; internal publication/receipt/pin interfaces keep generation and fencing | [ARCH] (MKT §9 L425-L426; COV §2 L42) |
| Rebuild and relocation (CP-016) | the kernel fences replaced identities and their placement epoch, validates protection and commits new generations before CP-017 may reclaim old data; stale placements are removed only after readers and recovery state move forward; a returning old node stays quarantined until membership and storage generations reconcile; relocation uses verified copy, generation change, fencing and retention guards before release | [ARCH] (MVP §17 L1199, L1201, L1205, L1208; MVP §6 L442; MVP §7 L550) |
| Dedup chunks | reuse pins and retiring handshake keep chunks of retained versions alive; no cross-namespace references | [ARCH] (MVP §10 L750; CPD §4 L149) |
| MVCC safe point | separate obligation owned by CP-019/SEAM-03 with one fenced GC coordinator per deployment; registration/renewal and safe-point advance share one ordering protocol so no reader gets a usable lease after GC passes its timestamp; coordinator uncertainty stops advancement; object pins and MVCC leases are distinct; mandatory Test 32 races registration, GC, expiry and failover with a successful protected-snapshot control | [ARCH] (MVP §6 L403-L405; CHECK §H1 L56; MVP §18 L1339) |
| Key destruction | [PROPOSED] the kernel issues a `KeyRetentionClearance` (sketch below) for one exact SEAM-15 `KeyRef` only when no record of a live, retained, held or backup-pinned version depends on that key version; it computes the clearance from the SEAM-03 RecordDirectory `key_ref` entries, the SEAM-03 `SupersedingEnvelope` entries (SEAM-04 OD-PF-18) and the SEAM-24 backup `KeyDependency` entries for exactly that `KeyRef` (authority, namespace, security domain, purpose, key ID and version), never for a whole namespace or a bare version number; nv-stx-kms refuses destruction unless a current clearance covers that `KeyRef` (SEAM-22 §3.20 guard 2) | [ARCH] refuse key deletion for retained data (MVP §18 L1302; MVP §10 L680); retention covers data keys and live deduplicated references (CONF §8 L326); key loss must not silently destroy retained objects (CONF §13.3 L505) |
| Backup replay | retention/hold changes replayed in commit order; restrictive update not remotely protected until its checkpoint is durable | [ARCH] (MVP §14 L1005) |
| Plugins | `mutation.admit` cannot weaken Object Lock; `object.retention-changed` cannot override holds; dispositions cannot undo legal holds or fake a scan; disabling a binding never erases Object Lock; effective processing rights are the intersection that includes retention rules; a tenant package cannot replace the kernel's retention enforcement; rejected or unreadable data still respects holds and retention; revocation fences future output publication and preserves holds | [ARCH] (MKT §6 L209-L210; MKT §9 L342; ADMIN §9.2 L287; COV §5 L132; MKT §4 L155, L165; ADMIN §5 L176; MKT §7 L261; MKT §14 L685) |
| Plugin forms | retention cannot become a plugin disable switch; generations and grants are rechecked at commit, and a preview cannot authorize a later stale write | [ARCH] (PCFG §5 L109; PCFG §4 L91) |
| Derived indexes and query | ACL/delete/retention changes invalidate query access at the core immediately; late workers and reordered upserts are fenced by source/index/binding generations so an old record never reappears as current head | [ARCH] (MKT §10 L503; FPC §4.1 L66) |
| NVIDIA `EnforcementProposal` | allowlisted containment only, executed after kernel revalidation; never object deletion or retention reduction | [ARCH] (NVI §3 L130) |
| Quota, billing, users | lowering ceilings, billing suspension and user deletion never delete retained data or bypass Object Lock | [ARCH] (ADMIN §6 L216; ADMIN §7 L239; ADMIN §2 L91) |
| Future dataset, cache and reservation providers | dataset pins are retention references, not preserved ACLs; providers propose revisions and pin changes while existing authority owns publication, retention and release; cache eviction never removes protected backing objects; reservation expiry releases resources only after consumers are fenced and never overrides Object Lock | [ARCH] (FPC §6 L106; FUTURE-FEATURES FF-002 L66; FPC §5 L94; FUTURE-AI-DATA-CENTER-PLAN §6 L91) |
| Namespace and tenant teardown | blocked by locked versions, recovery records and key versions until protection ends; tenant deletion is retention-aware | [ARCH] (MVP §6 L464; ADMIN §4 L141) |
| Transforms | locks and retention apply whether transforms are absent or enabled | [ARCH] (MVP §23 L1704) |
| Confidential adapters | cannot bypass locking or retention; Object Lock and writer fences keep their semantics | [ARCH] (CONF §1.3 L74; COV §9 L224) |

`ProtectionChangeEvent` (outbox payload; envelope and ordering by SEAM-03/SEAM-18) [PROPOSED]: `{kind: retention_changed | legal_hold_changed | object_lock_config_changed | protective_state_changed, identity_digest, bucket_id, internal_generation?, version_id?, old, new, protection_generation, actor, bypass_used: bool, commit_id?}`. `commit_id` is the SEAM-05 `CommitId` of the data-path publication or version mutation that changed protection; it is absent for `object_lock_config_changed` and `protective_state_changed`, which are not data-path commits.

Outbox classes (SEAM-03 §3.6.6 class registry) [PROPOSED], each emitted inside the transaction that commits the change:

| LK change | Outbox class | Payload |
|---|---|---|
| Retention change (`retention_changed`) | `object.retention-changed` | `ProtectionChangeEvent` |
| Legal-hold change (`legal_hold_changed`) | `object.legal-hold-changed` | `ProtectionChangeEvent` |
| Bucket Object Lock configuration change (`object_lock_config_changed`, BucketRecord `0x03`) | `bucket.config-changed` (the class SEAM-03 gives every BucketRecord configuration change) | `ProtectionChangeEvent` |
| Namespace `protection_state` change (`protective_state_changed`), and every other NamespaceFence `0x0F` write (epoch advance, `fence_state` or `lock_token_key_generation` change, `lock_counter_floor` raise by §3.12 tombstone GC or §3.17 step 2) | `namespace.fence-changed` (namespace-level, partition 0, SEAM-03 §3.12) | `ProtectionChangeEvent` for a `protection_state` change; otherwise `{namespace_epoch: {old, new}, fence_state: {old, new}, reason, restore_id?}` |
| Writer-lock state or ownership change: acquire, sweeper orphaning, reconcile, release, administrative break, transfer, restore recovery-blocking | `lock.changed` | `LockChangeEvent` (below) |

`LockChangeEvent` (payload of `lock.changed`) [PROPOSED]: `{transition: acquired | orphaned | reconciled | released | broken | transferred | recovery_blocked, identity_digest, bucket_id, lock_kind: workflow | operation, old_state, new_state, fencing_counter: {old, new}, owner_principal, actor, namespace_epoch, commit_id?}`; `commit_id` is set only for an operation lock. It never carries a lock token or `lock_token_fp`. A heartbeat that only advances `heartbeat_seq` and tombstone GC change no lock state and emit no `lock.changed`. A tombstone-GC transaction that raises `lock_counter_floor` writes NamespaceFence `0x0F` and therefore emits `namespace.fence-changed`, whose broker-filled `touched_keys` (SEAM-03 §3.6.6) also list the deleted WriterLock keys. Whether a heartbeat-only WriterLock write still needs a SEAM-24 touched-key event is for SEAM-24 OD-BAK-07 (restore re-blocks every restored lock, §3.17 step 2, so heartbeat progress need not be backed up).

**`KeyRetentionClearance`** (key-destruction row above) [PROPOSED]:

```rust
// crates/nv-stx-locks/src/retention.rs  [PROPOSED]; consumed by nv-stx-kms (SEAM-22 §3.20 guard 2)
pub struct KeyRetentionClearance {
    pub key: KeyRef,                                   // SEAM-15 KeyRef v1: authority, domain (namespace, security domain, purpose), key_id, version
    pub checked_protection_generation_watermark: u64,  // highest ProtectionGeneration change the check observed
    pub computed_at_commit_ts: u64,                    // SEAM-03 snapshot commit_ts the dependency scan read at
    pub issued_by: ServiceInstanceRef,                 // SEAM-02: the issuing kernel (node + role)
}
```

[PROPOSED] Dependencies checked for exactly `key`, in one SEAM-03 snapshot at `computed_at_commit_ts`: RecordDirectory entries whose `key_ref` equals `key` and whose `protection_state` is not `Retired`; `SupersedingEnvelope` entries wrapped under `key`; the SEAM-24 backup key dependencies of every backup that must stay restorable, read from the MD `0xB0` kind `0x0B` `BackupKeyDependency` index (SEAM-24 §3.12.1: key `(key_id, sub = key_version)`, value with `security_domain`, `purpose`, `provider` and the dependent repositories). Only kernel-verified repository thinning removes an index entry; no operator override exists (SEAM-22 §3.20 guard 3). Any match ⇒ the kernel issues no clearance. While `protection_state = uncertain` (§3.17) no clearance is issued for that namespace. nv-stx-kms re-evaluates guard 2 with a newly computed clearance when the cooling period ends and at destroy completion (SEAM-22 §3.20).

### 3.19 Audit events

[ARCH] Retention/hold changes and writer acquire/release/break are audited into the namespace's protected stream, with clock/configuration changes (MVP §7 L552; MVP §16 L1091). [PROPOSED] Event names (SEAM-18 owns the envelope, sequencing, integrity and requirement class): they are the `lk.*` rows of `schemas/telemetry/audit-kinds.v1.yaml` (code range `0x0003xxxx`, SEAM-18 §3.6). Every `lk.*` kind is requirement class A1 (SEAM-18 §3.6), denials included: `lk.writer_lock.acquire_denied` and `lk.protected_delete.denied` are always emitted, never optional, sampled or left to a namespace audit policy.

| Event | Stream | Mandatory fields |
|---|---|---|
| `lk.writer_lock.{acquired, acquire_denied, orphaned, reconciled, released, broken, transferred, recovery_blocked}` | namespace | identity digest, bucket ID, key per namespace privacy policy, actor, owner principal, fencing counter (old/new), lock_token_fp, reason |
| `lk.lock_policy.changed` | namespace | scope, old/new, generation, actor |
| `lk.object_lock_config.changed` | namespace | bucket, old/new, config generation |
| `lk.retention.changed`, `lk.retention.bypass_used`, `lk.legal_hold.changed` | namespace | version, old/new, protection generation, actor, bypass flags |
| `lk.protected_delete.denied` | namespace | path, reason code |
| `lk.namespace_epoch.advanced`, `lk.protection_state.changed` | namespace | old/new, reason, restore ID |
| `lk.time.policy_changed`, `lk.time.state_changed`, `lk.time.alarm`, `lk.time.verification_completed` | infrastructure; fanned out to namespaces with lock-enabled buckets (OD-LK-13) | generation, alarm, node, test_clock |
| `lk.record.unsupported` | infrastructure | record family, format version |

### 3.20 Defaults and limits (all [PROPOSED]; numbers are engineering proposals, not benchmarks, per MVP §1)

| Parameter | Default | Bound |
|---|---|---|
| Heartbeat interval | 10 s | 1 s - 300 s |
| Orphan after | 60 s | ≥ 3 × interval, ≤ 1 h |
| Sweeper page / period | 1,000 records / interval ÷ 2 | job budget (SEAM-21) |
| Tombstone retention | 7 days | ≥ longest capability TTL |
| Tokens per request | - | ≤ 16 |
| Lock token size | 210 B envelope (93 B header + 89 B payload + 28 B nonce and tag) / 280 base64url chars | fixed by `envelope_version` 1, `token_kind` 3 |
| Prefix lock policies per bucket | - | ≤ 1,024 |
| Active workflow locks per namespace | quota dimension (SEAM-21) | explicit, no silent cap |
| Default retention period | - | 1 day - 36,500 days (OD-LK-18) |
| Time sampling / evidence age / uncertainty / drift | 32 s / 300 s / 2 s / 100 ppm | policy |
| Forward step / rollback tolerance / peer disagreement | 60 s / 2 s / 5 s | policy |
| Expiry-block view age | 5 s | policy |
| Break / reconcile reason | required | ≤ 1 KiB |

[PROPOSED] (#1153, lane nv-stx3) See SEAM-13 §3.6: **SEAM-13 / SEAM-06:**

## 4 Invariants

| ID | Invariant | Tag | Test |
|---|---|---|---|
| INV-LK-01 | A lock identity is `(tenant, namespace, bucket-id, exact key)`; identical bucket/key names in different namespaces never contend, and lock state belongs to exactly one namespace | [ARCH] (MVP §7 L536, L562; MVP §1 L40) | CT-LK-01, CT-LK-05 |
| INV-LK-02 | In any committed state at most one session holds an active workflow lock per identity; acquire, transfer and break are quorum-backed transactions | [ARCH] (MVP §7 L560, L568) | CT-LK-05, CT-LK-14 |
| INV-LK-03 | The fencing counter of an identity strictly increases on every ownership change and never repeats, including across tombstone GC | [ARCH] monotonic (MVP §7 L562); [PROPOSED] floor mechanism | CT-LK-03, CT-LK-40 |
| INV-LK-04 | Every guarded publication rechecks active state, current namespace epoch, owner/session and fencing counter inside the publication transaction | [ARCH] (MVP §7 L568; MVP §9 L596) | CT-LK-04, CT-LK-06 |
| INV-LK-05 | A stale, partitioned or orphaned owner never publishes, even if its I/O completes later | [ARCH] (MVP §7 L570; MVP §18 L1303) | CT-LK-08, CT-LK-14 |
| INV-LK-06 | Heartbeat timeout never releases a workflow lock; it can only move it to orphaned | [ARCH] (MVP §7 L570) | CT-LK-08 |
| INV-LK-07 | Orphaned or recovery-blocked → active only through a quorum-backed reconciliation that issues a new counter; heartbeat or reconnect never reactivates | [ARCH] (MVP §7 L570; MVP §6 L466) | CT-LK-08 |
| INV-LK-08 | Administrative break requires scoped authority, increments the counter and emits an audit event | [ARCH] (MVP §7 L570) | CT-LK-09 |
| INV-LK-09 | A conflicting mutation without the owner's valid token is rejected with a documented retryable conflict; a lock is never ignored for clients without the extension | [ARCH] (MVP §7 L564) | CT-LK-06 |
| INV-LK-10 | `x-nv-stx-lock-token` is honoured only when listed in SigV4 signed headers | [ARCH] (MVP §7 L564) | CT-LK-07 |
| INV-LK-11 | Writer locks never block reads; readers see the last committed version; a new owner's base is the latest committed version | [ARCH] (MVP §7 L560; MVP §18 L1303) | CT-LK-05 |
| INV-LK-12 | A writer lock never authorizes bypass of retention, ACLs or namespace ownership | [ARCH] (MVP §7 L568) | CT-LK-20 |
| INV-LK-13 | No child lock policy is less restrictive than a mandatory ancestor; namespace, bucket and prefix policies share one generation sequence | [ARCH] (MVP §7 L566; COV §2 L69) | CT-LK-16 |
| INV-LK-14 | Lock policy never disables ordinary mutation consistency or retention | [ARCH] (MVP §7 L566) | CT-LK-16 |
| INV-LK-15 | nv-stx-lb holds no lock state; restart or replacement with empty caches leaves locks and multipart state correct | [ARCH] (MVP §1 L34; MVP §3 L236; MVP §12 L852; MVP §18 L1309) | CT-LK-11 |
| INV-LK-16 | Every entry point (HTTPS S3, cuObject/RDMA, management, nv-stxctl, bulk jobs, lifecycle, plugin `MutationProposal`/`OutputWriter`) passes the same guard | [ARCH] (MVP §7 L568; MVP §20 L1494; MKT §6 L247) | CT-LK-32 |
| INV-LK-17 | Lock tokens and lock refs are namespace-bound and fail in another namespace without disclosing foreign data | [ARCH] (MVP §6 L450; MVP §18 L1298) | CT-LK-31 |
| INV-LK-18 | Release succeeds only after the committed version is durable and visible, only with no in-doubt publication under the counter, and is idempotent across crashes | [ARCH] durable-and-visible release, idempotent crash recovery (MVP §7 L570); [PROPOSED] in-doubt rule (§3.12) | CT-LK-12 |
| INV-LK-19 | Restore never reactivates writer ownership: restored locks are recovery-blocked, a new `lock-token` ring generation is issued (no pre-restore token opens) and the namespace epoch advances before writes resume | [ARCH] recovery-blocked locks, new fencing generation, epoch before writes, no revival of writer ownership (MVP §6 L466; MVP §14 L1013; MVP §18 L1300); [PROPOSED] ring generation and value jumps (§3.17) | CT-LK-29, CT-LK-42 |
| INV-LK-20 | An asynchronous backup cluster is never a lock authority; DR promotion fences the old authority and advances the epoch before mutations | [ARCH] (MVP §7 L572) | CT-LK-30 |
| INV-LK-21 | Object Lock enabled ⇒ versioning enabled; neither can be disabled or suspended afterwards | [ARCH] (MVP §7 L548) | CT-LK-17 |
| INV-LK-22 | Publication applies effective default and explicit retention atomically with the version | [ARCH] (MVP §7 L550) | CT-LK-17 |
| INV-LK-23 | Active `COMPLIANCE` protection cannot be removed, shortened, mode-changed or have its version deleted by any API, CLI, administrator, break-glass or recovery path; extension is allowed | [ARCH] (MVP §7 L545; MVP §15 L1045, L1071; ADMIN §9.4 L320) | CT-LK-20 |
| INV-LK-24 | Weakening active `GOVERNANCE` protection requires the operation permission, `s3:BypassGovernanceRetention` and the explicit header; automated paths never bypass | [ARCH] (MVP §7 L544); [PROPOSED] automated paths | CT-LK-20 |
| INV-LK-25 | Legal hold is independent of retention, never expires and is removed only with legal-hold authorization, never by bypass | [ARCH] (MVP §7 L546) | CT-LK-21 |
| INV-LK-26 | Every destructive path checks current protection through the same concurrency protocol as retention updates; cached permission is never sufficient | [ARCH] (MVP §7 L550; MVP §6 L498); [PROPOSED] realised as a write conflict on the version record (§3.14.3) | CT-LK-22, CT-LK-24 |
| INV-LK-27 | A protected version's manifest and every referenced chunk stay pinned; relocation releases old copies only after durable verified replacement | [ARCH] (MVP §7 L550; MVP §10 L748) | CT-LK-24 |
| INV-LK-28 | New versions or delete markers at a key never reduce protection of retained versions | [ARCH] (MVP §7 L548) | CT-LK-17 |
| INV-LK-29 | Restore preserves retention dates and holds, never restarts timers, and restores under protective hold when protection is uncertain; an earlier snapshot never removes a later hold | [ARCH] (MVP §7 L556; MVP §14 L1013) | CT-LK-29 |
| INV-LK-30 | Unsupported retention fields are rejected explicitly | [ARCH] (MVP §7 L556) | CT-LK-17 |
| INV-LK-31 | Expiry-based deletion requires qualified time; rollback, forward jump, disagreement or uncertainty blocks it until a verification resolves it | [ARCH] (MVP §7 L552; ADMIN §9.4 L313) | CT-LK-26, CT-LK-27, CT-LK-43 |
| INV-LK-32 | A local timer or highest observed timestamp is never proof of expiry | [ARCH] (MVP §7 L552) | CT-LK-27 |
| INV-LK-33 | No caller, `ClockQualitySource` observation or Firefly evidence can set a clock or frontier that shortens protection | [ARCH] (ADMIN §9.7 L364; COV §2 L67; MVP §16 L1107) | CT-LK-27 |
| INV-LK-34 | nv-stx never runs a competing clock servo and never changes time to expire Object Locks | [ARCH] (NVI §2 NVI-08 L67) | CT-LK-27 |
| INV-LK-35 | Time-derived retain-until dates use the qualified upper bound; expiry uses the qualified lower bound | [PROPOSED] | CT-LK-27, CT-LK-47 |
| INV-LK-36 | Orphan detection uses observer-local monotonic elapsed time over an unchanged heartbeat sequence, never a cross-node wall-clock comparison | [PROPOSED] | CT-LK-08 |
| INV-LK-37 | Every fencing epoch/generation is monotonic, never reused, persisted before use, compared exactly; stale or missing values reject | [ARCH] stale epochs reject (MVP §12 L969, L973); [PROPOSED] persistence, exact comparison and missing-value rules (§3.3) | CT-LK-40 |
| INV-LK-38 | A metadata fence never releases or reuses buffers with possible outstanding DMA; a stale token never frees a new owner's buffers | [ARCH] (MVP §7 L570; MVP §12 L928; MVP §18 L1303; CONF §6 L306; MKT §5 L188; MKT §11 L547) | CT-LK-09, CT-LK-38 |
| INV-LK-39 | Baseline `FreshnessProvider` adds no network hop or witness call; hooks carry object, lock and key-policy generations; a hook failure blocks acknowledgement or read | [ARCH] (MVP §4 L341; CONF §14 C1 L539; MVP §18 L1325) | CT-LK-33, CT-LK-44 |
| INV-LK-40 | Logs never contain raw lock tokens | [ARCH] (MVP §16 L1089) | CT-LK-35 |
| INV-LK-41 | Lock actions, retention/hold changes and clock/configuration changes produce protected audit events | [ARCH] (MVP §7 L552; MVP §16 L1091) | CT-LK-35 |
| INV-LK-42 | On metadata quorum loss, all lock, retention and policy mutations stop; no cached lock state substitutes | [ARCH] (MVP §6 L500; MVP §12 L969) | CT-LK-13 |
| INV-LK-43 | Development mode, workspace reset and debugging never waive Object Lock, suspend lease/retention checks or extend leases | [ARCH] (MVP §3 L230, L252; MKT §11 L525; PDE §2 L37; PDE §3 L64; PDE §5 L119; MVP §20 L1534) | CT-LK-36 |
| INV-LK-44 | Plugins cannot weaken Object Lock or legal holds through any hook, disposition or form | [ARCH] (MKT §6 L209-L210; MKT §9 L342; PCFG §5 L109) | CT-LK-32 |
| INV-LK-45 | Key versions needed by retained versions or backups are never destroyed; a `KeyRetentionClearance` names exactly one `KeyRef` and is computed from that `KeyRef`'s dependencies only | [ARCH] (MVP §10 L680; MVP §18 L1302); [PROPOSED] per-`KeyRef` clearance (§3.18) | CT-LK-37 |
| INV-LK-46 | Quota lowering, billing suspension and user deletion never delete retained data or bypass Object Lock | [ARCH] (ADMIN §6 L216; ADMIN §7 L239; ADMIN §2 L91) | CT-LK-25 |
| INV-LK-47 | An unknown lock state, record format or required extension is treated as held/protected (fail closed) | [ARCH] reject unknown required formats and capabilities (MVP §4 L333, L339); [PROPOSED] held/protected interpretation | CT-LK-34 |
| INV-LK-48 | Placement and routing hints never change the pinned version, authorization, retention or fencing outcome, and partitioned nodes never grant writer ownership | [ARCH] (MVP §18 L1307; MVP §12 L973) | CT-LK-41 |
| INV-LK-49 | Rebuild and relocation fence replaced identities and placement epochs, validate protection and commit new generations before old data is reclaimed; a returning node stays quarantined until membership and storage generations reconcile | [ARCH] (MVP §17 L1199, L1201, L1208; MVP §6 L442) | CT-LK-24, CT-LK-39 |
| INV-LK-50 | A namespace restore never rewinds or changes another namespace and never maps data into a different namespace | [ARCH] (MVP §6 L434, L466; MVP §18 L1300; ADMIN §9.4 L318) | CT-LK-29 |
| INV-LK-51 | A §3.15.4 trusted-time value decoded from bytes (DM-CBE, wire or record) passes the same rules as its constructor: an unknown code or a malformed value is refused with the decode error, never defaulted or clamped (records and enums met in a lock or protection decision keep INV-LK-47's held/protected reading) | [PROPOSED] (§3.15.4, 0.3) | CT-LK-47 |

## 5 Versioning and compatibility

| Item | Rule | Tag |
|---|---|---|
| Seam version | `SEAM_VERSION = "0.1"` in `crates/nv-stx-locks/`; bumped with this document | [PROPOSED] (brief §4) |
| Records | each LK record carries `format_version`; readers reject an unknown required version or required extension; optional extensions are preserved on rewrite | [ARCH] (MVP §4 L339) |
| Enums (lock state, mode, policy mode, time state) | a reader that meets an unknown value treats the lock as held, the version as protected and time as unqualified | [PROPOSED] fail closed |
| Lock token | SEAM-02 §3.14 `envelope_version` plus `token_kind` 3 identify the payload layout; a changed payload layout needs a new envelope version or a new token kind registered in SEAM-02 §3.14, never a reinterpretation of kind 3; `payload_len` ≠ 89 is rejected; nodes accept only versions they implement; ring rotation accepts the {`Active`, `VerifyOnly`} key IDs and retires the `VerifyOnly` key only when no lock record references it or every token sealed under it has expired (§3.8 rotation rule) | [PROPOSED] |
| Mixed-version clusters | a node that does not implement the LK version required by a namespace profile must not serve publications for it | [ARCH] reject unknown required capabilities (MVP §4 L333) |
| Schema changes | additive optional fields only within a major version; required-field additions need a new record version and the SEAM-03/SEAM-04 compatibility protocol | [PROPOSED] |
| Migration | none needed (greenfield); profile/trust-class changes use new namespaces, not record reinterpretation | [ARCH] (MVP §4 L339, L347) |
| `FreshnessProvider` | trait version frozen at C1 handoff; new profiles are additive variants; unknown profile ⇒ reject | [ARCH] (COV §10 L240; MVP §4 L333) |
| Architecture coupling | changes to §4 contract decisions update the architecture plan and companion contracts in the same change | [ARCH] (MVP §4 L349) |

## 6 Failure semantics

### 6.1 Failure behaviour

| Failure | Behaviour | Tag |
|---|---|---|
| TiKV/PD quorum loss | lock, retention, policy and epoch mutations fail `LK_AUTHORITY_UNAVAILABLE` (retryable); reads needing fresh authorization fail unless an explicit lease policy covers them | [ARCH] (MVP §6 L500; MVP §12 L969) |
| Catalog or infrastructure domain unavailable | time policy/block records unreadable: expiry decisions stop once cached views exceed `block_view_max_age_ms`; namespace lock operations continue if namespace authority is healthy | [ARCH] catalog rule (MVP §6 L426); [PROPOSED] expiry |
| Ambiguous commit on acquire/release/break | retry with the same idempotency key returns the original result; never two owners | [ARCH] (ADMIN §3 L100); [PROPOSED] |
| Ambiguous publication under a lock | owner resolves the `CommitId` with SEAM-05 `reconcile(commit_id)` before retry or release | [ARCH] (MVP §12 L971) |
| nv-stx-lb member death | in-flight request fails; client retries through another member; lock state unaffected | [ARCH] (MVP §12 L854) |
| nv-stx-storage worker death during staging | staged data abandoned and reclaimed by IO/CP-017; lock unaffected; buffers kept until DMA completion or fencing | [ARCH] (MVP §9 L601; MKT §5 L188) |
| Owner client crash or partition | heartbeats stop → orphaned → reconcile or break | [ARCH] (MVP §7 L570) |
| Sweeper crash | orphan detection restarts; never early | [PROPOSED] |
| Debugger pause of an owner or core | leases and orphan detection continue; no DMA completion is assumed | [ARCH] (MVP §3 L252; PDE §5 L119; DIST §2.1 L63) |
| Time source loss | uncertainty grows; `Degraded` after the bound; expiry blocked; existing locks unaffected | [ARCH] (MVP §7 L552) |
| Clock rollback / jump / disagreement | `Blocked`; cluster expiry block raised; verification job required | [ARCH] (MVP §7 L552; ADMIN §9.4 L313) |
| Restore with uncertain protection | `protection_state = uncertain`; destructive paths denied | [ARCH] (MVP §14 L1013) |
| `FreshnessProvider` hook failure | no acknowledgement / no read authority | [ARCH] (MVP §18 L1325) |
| Unknown record or token format | reject; lock treated as held | [ARCH] reject (MVP §4 L339); [PROPOSED] treated as held |
| Embedded DPU restart (optional embedded-BF4 profile) | one restart removes both the compute client's connectivity and that nv-stx ingress member; drain and fence that member; locks held by its client sessions follow the normal orphan path | [ARCH] (MVP §19 L1398); [PROPOSED] orphan path |
| Verifier/collateral loss | ineligible execution fenced; stored data and quorum preserved | [ARCH] (MVP §18 L1323) |

### 6.2 LK error codes [PROPOSED] (taxonomy and final mapping owned by SEAM-20 and SEAM-07)

The kind is SEAM-20's classification of each code (SEAM-20 §3.6 LK table). The S3 and management columns are that kind's SEAM-20 §3.20 / §3.21 default; LK requests no per-code `s3` or `http` override in `schemas/errors/lk.v1.toml`, so a different rendering needs a SEAM-20 §3.6 change first. Only registered code names reach S3 (`x-nv-stx-error-code`, SEAM-20 §3.20).

| Code | Meaning | Kind (SEAM-20 §3.6) | Retry class | S3 (SEAM-20 §3.20) | Management (SEAM-20 §3.21) |
|---|---|---|---|---|---|
| `LK_LOCK_HELD` | another session holds the lock | `lock_conflict` | retryable conflict | 409 `OperationAborted` | 409 |
| `LK_LOCK_ORPHANED` | lock orphaned | `lock_conflict` | retry after reconciliation | 409 `OperationAborted` | 409 |
| `LK_LOCK_RECOVERY_BLOCKED` | restored lock awaiting reconciliation | `state_conflict` | not retryable | 400 `InvalidRequest` | 409 |
| `LK_LOCK_REQUIRED` | `required` policy, no token | `precondition_required` | not retryable without acquire | 403 `AccessDenied` | 428 |
| `LK_FENCED` | stale token/session/counter | `fenced` | not retryable | 409 `OperationAborted` | 409 |
| `LK_NAMESPACE_EPOCH_STALE` | epoch changed | `stale_generation` | reconcile/refresh | 503 `ServiceUnavailable` | 409 |
| `LK_TOKEN_INVALID` | malformed envelope, header not SigV4-signed, unknown or retired ring key, AEAD open failure, expired, wrong namespace | `invalid_argument` | not retryable | 400 `InvalidArgument` for every cause, including a foreign-namespace token, so the cause is never an oracle (SEAM-20 §3.9) | 400 |
| `LK_OPERATION_IN_PROGRESS` | short operation lock held | `lock_conflict` | retryable | 409 `OperationAborted` | 409 |
| `LK_OPERATION_IN_DOUBT` | release blocked by an unresolved publication | `lock_conflict` | retryable after resolution | - | 409 |
| `LK_RETENTION_ACTIVE`, `LK_COMPLIANCE_IMMUTABLE`, `LK_LEGAL_HOLD_ACTIVE` | protection blocks the action | `retention_protected` | not retryable | 403 `AccessDenied`, or per reference matrix (OD-LK-02) | 409 |
| `LK_BYPASS_NOT_PERMITTED` | header without permission, or permission without header | `permission_denied` | not retryable | 403 `AccessDenied` | 403 |
| `LK_OBJECT_LOCK_IRREVERSIBLE` | disable lock or suspend versioning | `state_conflict` | not retryable | 400 `InvalidRequest` (reference matrix confirms, OD-LK-02) | 409 |
| `LK_OBJECT_LOCK_NOT_ENABLED` | retention on a bucket without Object Lock | `state_conflict` | not retryable | 400 `InvalidRequest` (reference matrix confirms, OD-LK-02) | 409 |
| `LK_UNSUPPORTED_LOCK_FIELD` | field outside the verified baseline | `unsupported_feature` | not retryable | 501 `NotImplemented`, or 400 `InvalidRequest` for an unsupported header combination listed in the manifest | 501 |
| `LK_TIME_UNQUALIFIED` | decision needs qualified time | `freshness_unavailable` | retryable, long backoff | 503 `ServiceUnavailable` | 503 |
| `LK_EXPIRY_BLOCKED` | expiry deferred | `freshness_unavailable` | deferred (lifecycle lag) | - | 503 |
| `LK_PROTECTION_UNCERTAIN` | namespace under protective hold | `retention_protected` | not retryable until reconciled | 403 `AccessDenied` | 409 |
| `LK_POLICY_VIOLATION` | weaker than mandatory parent | `parent_limit_exceeded` | not retryable | - | 409 |
| `LK_AUTHORITY_UNAVAILABLE` | quorum or namespace authority lost | `authority_unavailable` | retryable | 503 `ServiceUnavailable` | 503 |
| `LK_UNSUPPORTED_RECORD` | unknown required format/state | `unsupported_feature` | not retryable | 501 `NotImplemented` | 501 |
| `LK_FRESHNESS_UNAVAILABLE` | freshness permit unavailable | `freshness_unavailable` | per profile | 503 `ServiceUnavailable` | 503 |

## 7 Security and isolation

| Rule | Tag |
|---|---|
| Lock state, tokens, refs and protection records carry verified tenant/namespace ownership; foreign or missing ownership rejects | [ARCH] (MVP §6 L413) |
| Errors never reveal foreign names, owners or lock existence; to achieve this, authorization runs before lock evaluation | [ARCH] no cross-namespace disclosure, redacted errors (MVP §18 L1298; ADMIN §3 L102); [PROPOSED] evaluation order |
| Lock owner is the authenticated principal/session in the metadata authority, never an ingress instance | [ARCH] (MVP §12 L830) |
| No administrator, super administrator, break-glass, recovery identity or node-local recovery credential bypasses Object Lock or invents an epoch, and no administrative role gets raw cross-namespace database access | [ARCH] (MVP §15 L1045, L1071; ADMIN §2 L87; ADMIN §3 L106; CPD §1 L49; MKT §9 L283; CONF §5.6 L243) |
| Tokens are bearer capabilities bound to principal, session, counter and namespace; another principal presenting a token gets `LK_LOCK_HELD` plus an audit record | [PROPOSED] |
| Raw tokens never appear in logs, traces, support bundles or audit; only `lock_token_fp` | [ARCH] (MVP §16 L1089) |
| Development mode requires withdrawing production leases (including key leases) and fencing stale work; it never waives Object Lock; the card receives no production trust or customer credentials while in that mode | [ARCH] (MVP §3 L252; CPD intro L25; MKT §11 L525) |
| Time sources are admitted by authenticated policy; unauthenticated time is never qualified; clock evidence is advisory | [ARCH] (MVP §7 L552; NVI §2 NVI-08 L67) |
| Strict hardening closes OS-level shortcuts (clock, format, key delete) so an API restriction cannot be replaced by a shell action | [ARCH] (MVP §7 L554) |
| Buffer/worker reuse follows revoke, fence, drain, clear, new generation | [ARCH] (MVP §6 L428; MVP §4 L312) |
| Confidential profiles later bind epochs, holds and retention into witnessed history; old receipts never revive revoked authority | [ARCH] (CONF §14 C4 L565-L567) |

**Must never cross the seam**: raw lock tokens into logs; lock state into nv-stx-lb, HAProxy, the console or the shared catalog; the namespace `lock-token` ring into nv-stx-lb, plugin workers, nv-stx-console or TiKV/PD; a namespace's lock or protection records into another namespace's transactions, exports or backups; clock-quality observations as qualification (baseline evaluator, OD-LK-24); plugin code into the guard transaction.

## 8 Performance and resource budgets

All numbers are [PROPOSED] engineering targets to be measured in M0/M1 (MVP §1 framing).

| Item | Budget |
|---|---|
| Guard cost per publication | ≤ 1 additional guarded point read (lock record) plus cached policy and namespace-fence reads; no extra network round trip when SEAM-03 co-locates the lock and head records |
| `BaselineFreshness` | zero I/O, zero allocation per call |
| Lock-token verification | plaintext-header checks only at nv-stx-lb; 1 AES-256-GCM open (93 B associated data, 89 B payload) per presented token at the storage kernel |
| Heartbeat load | 1 small write per lock per interval (10 s default); measured at the declared lock count |
| Orphan sweeper | ≤ 1,000 records per page; one job per namespace under its job budget |
| Lock-policy evaluation | O(depth) on a cached chain, invalidated by generation |
| Time evaluator | one sampling round per 32 s per node that runs nv-stx-storage or nv-stx-lb (one evaluator per node where both run, §3.15.1); `TrustedTime::now()` O(1) without I/O |
| Contention | no namespace-wide hot key on the publication path; [ARCH] scope coordination narrowly and benchmark contention rather than serializing every write on one key (MVP §6 L498) |
| Scale | lock authority covers the qualified 64-node cluster [ARCH] (MVP §7 L572); sweeper and heartbeat load measured at 64 nodes in M3 |

## 9 Stage applicability

[PROPOSED] Mapping of LK work onto the stages. Stage content is fixed by MVP §21 L1556-L1584 and PDE §7 L139-L154; LK's own release gates are [ARCH]: core enforcement in M1 and full conformance in M2 (MVP §7 L515; COV §2 L43), trusted time M1 retention safety and M2 full lock qualification (COV §2 L67).

| Stage | Frozen / built / qualified for LK | On the single fsp01 BF3 (brief §6) | Needs more hardware or other evidence |
|---|---|---|---|
| M0 | Freeze LK record schemas, the lock-token payload layout (SEAM-02 envelope `token_kind` 3) and its golden envelope vectors, the epoch registry, LK error codes, `FreshnessProvider` trait shape, guard-set table as part of the initial versioned record/RPC/profile schemas (MVP §21 L1570); resolve every OD-LK whose "Decide by" is M0 (OD-LK-11, -15, -17, -19, -22 and -24 are decided later; OD-LK-12 is pinned in M0 and confirmed in M2); pin the Cloudian release/client reference matrix (MVP §23 L1680); pin the CP-019 client and assess its shared-guard primitive for OD-LK-04 (M1 then proves pessimistic locking and ambiguous commits, MVP §6 L395); select authenticated time-source kinds; qualify `CLOCK_BOOTTIME` behaviour on the pinned BSP | `nv-stx-locks` unit/golden tests built off-card (aarch64, glibc 2.35); single-member TiKV/PD guard-primitive feasibility on card; observe the card's unsynced clock (more than one year behind after reboot) as `Unqualified`. fsp01 cannot supply M0's disk-ownership evidence: its XFS data disk is the host's NVMe exported over NVMe-oF, which fails "access local disks without host services" (MVP §21 L1582; brief §6) | BF4 SKU feasibility (no BF4 in the lab); a BF3 with DPU-owned storage for the stop/go evidence; HyperStore reference deployment (off-card) |
| DEV-0 | Real namespace-fence record and epoch check in the real publication path of the raw object slices (CP-014 XFS, CP-019 TiKV/PD, CP-021 S3, CP-013 allocation, CP-018 authorization, CP-023 management; PDE §7 L145); lock-record family read in the guard (empty); time evaluator in reporting mode; restart recovery keeps fence state; development enable refused while production leases are active (MVP §3 L252) | All of it on fsp01, with the NVMe-oF XFS disk labelled development-only (crash/power-loss durability results from it do not count) | - |
| DEV-1 | Writer-lock API, token, S3 enforcement, lock policy, Object Lock six operations, development test clock; real S3 lock scenarios through console/CLI/MCP, causal traces of lock decisions (PDE §6 L129; PDE §5 L125) | Lock state machine, conflicts between concurrent clients, nv-stx-lb and nv-stx-storage restarts, orphaning of a paused client, TiKV stop (single-member "quorum loss", not a minority partition), Object Lock with ordinary S3 clients, test-clock expiry, unsynced-clock blocking. Runs carry a `card-guard` heartbeat timeout and pull back only on a throttle signal, with temperatures recorded (operator decision, 1 November 2026 (D25)); soak runs are allowed on fsp01 | Cross-node exclusion; real authenticated time sources across nodes |
| DEV-2 | CP-007/CP-008 output publication through `OutputWriter`/`MutationProposal` rechecks locks and retention; stale/cancelled job fencing | Yes, on fsp01 | - |
| DEV-3 | CP-003 per-item lock/retention checks, CP-004 lifecycle with trusted-time recheck, CP-005 retention replay and single-node restore with epoch advance and protective hold, CP-017 GC protection guard, KMS key-destruction refusal when KMS is selected | Yes, single node (colocated KMS is a development boundary, MVP §3 L236) | Dedicated KMS cards for KMS boundary claims |
| DEV-4 | Multi-card: racing acquisitions on different nodes, owner partition/resume, gateway failure during multipart completion, 3+ member quorum loss, multiple nv-stx-lb members behind HAProxy, cross-card RDMA fencing, peer time disagreement | Not provable on one card. The p0/p1 port-to-port loopback does not prove remote RDMA, and one card has no independent failure domains (PDE §2 L45; brief §6) | ≥ 3 independent BF3/BF4 nodes (PDE §2 L42 requires at least two real cards plus the qualified fabric for remote RDMA; quorum-loss tests need a 3-member group), switch fabric, HAProxy tier |
| M1 | Core enforcement: global locks and Cloudian/S3 lock semantics tests on 3-4-node BF4 replicated storage plus combined single-node BF3/BF4 development (MVP §21 L1571, L1580; MVP §7 L515); lock enforcement passes before any customer data is stored (MVP §18 L1364; MVP §21 L1584); retention safety under trusted time (COV §2 L67); basic restore with epoch advance (COV §2 L54); baseline `FreshnessProvider` with hook failure injection (MVP §18 L1325) | Single-node development profile only; no HA or durability claim (MVP §3 L232). fsp01 cannot qualify the combined BF3 development profile while its data disk is host-exported NVMe-oF (brief §6) | BF4 multi-node cluster; a BF3 with DPU-owned storage; a BF4 for the combined BF4 profile |
| M2 | Full lock interoperability and hardening (MVP §21 L1572); full Cloudian reference operation matrix; key/retention/clock tests; strict retention hardening; full trusted-time lock qualification (COV §2 L67); continuous backup/PITR protection replay and isolated restore; protection ledger if offered | Functional regression only | Multi-node, reference HyperStore, dedicated KMS |
| M3 | 8-64-node lock authority, rack/site loss, rolling upgrades preserving fencing, sustained heartbeat/sweeper load, 64-node time status | BF3 development results reported separately (MVP §21 L1573) | 64-node BF4 deployment |
| C1/C4 (confidential, not M-stage) | C1 freezes `FreshnessProvider`; C4 adds witness, protected time and history binding of epochs, holds and retention (COV §10 L240, L243) | - | Confidential hardware |

## 10 Conformance tests

| ID | What | Level |
|---|---|---|
| CT-LK-01 | Identity digest and record keys differ for identical bucket names/keys in different namespaces; property test over key bytes (Unicode, repeated/trailing slashes) | unit |
| CT-LK-02 | Lock-token envelope vectors (SEAM-02 §3.14, `token_kind` 3): encode/seal/open/decode with fixed test ring keys and nonces; wrong namespace, wrong `sealing_key_id`, retired key, flipped header or payload bits (AEAD failure), truncation, padding, a prefix, unknown envelope version, wrong token kind, `payload_len` ≠ 89 and payload `namespace_epoch` ≠ `scope_generation` all reject | golden-fixture |
| CT-LK-03 | Exhaustive writer-lock transition table (§3.7) including counter changes | unit |
| CT-LK-04 | Exhaustive publication decision table (§3.9) | unit |
| CT-LK-05 | Concurrent acquisitions on one key give exactly one owner; identical key in another namespace acquires concurrently; new owner's base equals latest head; readers unaffected | real-card |
| CT-LK-06 | Non-owner PUT, COPY, multipart complete, DELETE, tagging on a locked key get the retryable conflict; owner succeeds; standard client without extension rejected | real-card |
| CT-LK-07 | Token header absent from SignedHeaders is rejected | real-card |
| CT-LK-08 | Paused owner (SIGSTOP) becomes orphaned; heartbeat after resume fails; reconcile issues counter + 1; old token cannot publish | real-card |
| CT-LK-09 | Administrative break with audit; stale owner's staged PUT fails at publication; its buffers are not reused before completion | real-card |
| CT-LK-10 | Held-object multipart: parts through different connections, break mid-upload, completion fails, abort succeeds | real-card |
| CT-LK-11 | nv-stx-lb restart and replacement with empty caches during lock-held multipart | real-card (single card), multi-card (M1) |
| CT-LK-12 | Crash injected during release; retry is idempotent; in-doubt publication blocks release | real-card |
| CT-LK-13 | TiKV/PD unavailable: lock and retention mutations fail closed | real-card (single member), multi-card (minority) |
| CT-LK-14 | Race acquisitions on different nodes; partition the owner node; resume stale owner; no publication (MVP §18 L1303) | multi-card |
| CT-LK-15 | Gateway failure during multipart completion under a lock | multi-card |
| CT-LK-16 | Policy inheritance, mandatory floor, prefix longest match, `required` mode, policy change racing publication | unit + real-card |
| CT-LK-17 | Six Object Lock operations, lock-enabled bucket creation, versioning suspension refused, default retention at publication, new versions/delete markers, unsupported fields rejected, with ordinary S3 clients | real-card |
| CT-LK-18 | Full comparison with the pinned Cloudian/S3 reference matrix (MVP §18 L1302) | real-card + reference cluster (M2) |
| CT-LK-19 | Exhaustive retention change and destructive decision tables | unit |
| CT-LK-20 | Governance bypass needs permission and header; compliance immutable via S3, management, nv-stxctl local, break-glass and `/v1/recovery`; writer lock gives no bypass | real-card |
| CT-LK-21 | Legal hold independent; bypass cannot remove it; hold blocks delete after expiry | real-card |
| CT-LK-22 | DeleteObjects with mixed retention/lock states: per-key results, idempotent retry | real-card |
| CT-LK-23 | CP-004 lifecycle expiry with test clock; deferred while time unqualified; resumes after verification | real-card |
| CT-LK-24 | GC cannot retire protected versions; retained chunks pinned with CP-009 selected and absent; relocation keeps protection | real-card |
| CT-LK-25 | Teardown blocked by protected versions; quota lowering, billing suspension and user deletion keep retained data | real-card |
| CT-LK-26 | fsp01 unsynced clock: evaluator `Unqualified`; expiry blocked; time-dependent Object Lock writes rejected; extensions and holds allowed | real-card |
| CT-LK-27 | Test clock rollback, forward jump, drift, source disagreement ⇒ `Blocked`; verification clears; `ClockQualitySource` cannot qualify or advance, including inaccurate, stale and discontinuous clock evidence (NVI §6 L176); upper/lower bound rules | unit + real-card |
| CT-LK-28 | Peer time disagreement across nodes raises the cluster expiry block | multi-card |
| CT-LK-29 | Namespace restore: the live namespace keeps serving S3 and lock mutations while staging writes only the `0x31` domain; mutations are rejected from `promoting{restore_id}` until step 7; dates and holds preserved, locks recovery-blocked, new `lock-token` ring generation, epoch advanced, protective hold when uncertain | real-card (DEV-3), multi-card (M2) |
| CT-LK-30 | DR promotion fences the old authority and advances the epoch first; async backup cluster refuses lock acquisition | multi-card (M2) |
| CT-LK-31 | Cross-namespace replay of tokens and lock refs fails without disclosure | real-card |
| CT-LK-32 | CP-008 `OutputWriter`/`MutationProposal`, CP-003 items and `mutation.admit` cannot bypass locks or weaken retention; cancelled job cannot publish | real-card |
| CT-LK-33 | `FreshnessProvider` hooks invoked with generations; injected hook failures block acknowledgement/read; baseline adds no network I/O | unit + real-card |
| CT-LK-34 | Record schema round trips; unknown required fields/states fail closed | golden-fixture |
| CT-LK-35 | No raw tokens in logs/traces/bundles; audit events present for every §3.19 action | real-card |
| CT-LK-36 | Development enable refused with production locks/leases active; reset is not selective deletion; debug pause does not stop orphaning | real-card |
| CT-LK-37 | KMS refuses destruction of a key version referenced by a retained version, a superseding envelope or a backup `KeyDependency`; a clearance for one `KeyRef` is refused for another key ID, purpose, security domain or version of the same namespace | real-card (DEV-3), dedicated KMS (M2) |
| CT-LK-38 | Worker/buffer reuse raced against late DMA completion and stale writer capabilities (with SEAM-09) | multi-card |
| CT-LK-39 | 64-node lock authority scale and soak, rack loss | multi-card (M3) |
| CT-LK-40 | `FenceSet` comparisons: equality, floors, missing or unknown members reject; counter floor across tombstone GC | unit |
| CT-LK-41 | Change placement hints, expire telemetry and restart nv-stx-lb members while a locked object is published and read; the pinned version, authorization, retention and fencing outcome are unchanged (MVP §18 L1307) | real-card (single LB), multi-card |
| CT-LK-42 | After restore, no pre-restore namespace epoch, fencing counter or lock token is accepted, including a token whose counter value equals the restored counter + 1; `lock-token` ring rotation retires the previous key ID only when unreferenced or when every token sealed under it has expired, and a restore's new ring generation leaves no earlier key accepted | unit + real-card |
| CT-LK-43 | Destructive decision table (§3.14.2) under `Indeterminate` time: lifecycle and GC defer with `LK_EXPIRY_BLOCKED` for both modes; governance bypass via S3 still succeeds without qualified time; compliance never | unit + real-card |
| CT-LK-44 | `FreshnessReadContext` carries the read version's `published_under`, the current writer fence and lock-policy generation; an injected read-hook failure blocks GET/HEAD/LIST authority | unit |
| CT-LK-45 | nv-stx-lb time evaluator: on an ingress-only node with no admitted source it stays `Unqualified`, S3 reports not ready and rejects new requests with 503 (SEAM-07 §3.26); with a test clock, SigV4 skew and presigned expiry are judged against `QualifiedNow`; on a node shared with nv-stx-storage it uses the storage evaluator over the local supervisor channel; it never writes `TimeFrontier`, `RetentionExpiryBlock` or `NodeTimeStatus` records | unit + real-card |
| CT-LK-46 | S3 responses for every §3.9 rejection row carry `x-nv-stx-error-code` only as a registered `LK_*` name (for example `LK_LOCK_REQUIRED`) and only when the compatibility manifest lists it; with the code unlisted the header is absent | real-card |
| CT-LK-47 | §3.15.4 value types (0.2): `QualifiedNow::new` refuses `lower > upper` and accepts `lower == upper`; with `lower < t ≤ upper`, `definitely_reached(t)` is false while `possibly_reached(t)` is true, and at `lower == t` both are true while `definitely_after(t)` is false (the paired positives); `TimeQuality` decodes 1-3 and refuses 0, 4 and 255; `TimeEvidenceId` refuses 0; `checked_add_ms` returns `None` at overflow and `saturating_ms_until` 0 for an earlier instant; the DM-CBE encoding of a fixed `QualifiedNow` equals a golden vector from an independent reference (48 bytes), round-trips, and a byte string with `lower > upper`, a zero generation or evidence, a nil node, or trailing bytes is refused | unit, golden |

## 11 Related seams

| Seam | Relationship | Shared types/rules |
|---|---|---|
| SEAM-01 WS | places `crates/nv-stx-locks/` and its dependency direction, with `nv-stx-locks` → `nv-stx-metadata` as its only same-layer edge (§3.3); no `nv-stx-locks` → `nv-stx-platform` edge, because `ClockQualityObservation` is re-exported from `nv-stx-types` (OD-WS-20 (b)); schema file names (§3.18) | seam tags, `SEAM_VERSION`, `<name>.v<major>.<ext>`; OD-WS-20 |
| SEAM-02 DM | provides identity and generation base types, the namespace lifecycle that LK fence sub-states map to, the scoped-token envelope that carries lock tokens, and the declaration and encoding of `ClockQualityObservation` | `NamespaceEpoch`, `PrincipalId`, `InternalGenerationId`, `CommitId`, `ServiceInstanceRef`, `WriterFenceRef`, `LockSessionId` (kind `0x0023` `ls`), LK generation newtypes (`NonZeroU64`; `LockTokenKeyGeneration` `NonZeroU32`) (§3.4); envelope `token_kind` 3 (§3.8); §3.15 states and `suspension_reason` `dr_fenced` with its exit rule (§3.17; SEAM-02 OD-DM-21); `ClockQualityObservation` (SEAM-02 §3.7a, §3.15.4 here) |
| SEAM-03 MD | stores the LK record families: namespace `0x0C` LockPolicy, `0x0F` NamespaceFence, `0x12` WriterLock and `0x18` WriterLockStateIndex (the sweeper index), protection fields in `0x11` ObjectVersion and Object Lock configuration in `0x03` BucketRecord (SEAM-03 §3.4.4); infrastructure `0x0F` TimePolicy, `0x16` TimeFrontier, `0x17` RetentionExpiryBlock and `0x18` NodeTimeStatus (SEAM-03 §3.4.5, the record home OD-LK-08 asked for); provides transactions, shared guard, the outbox classes `lock.changed`, `object.retention-changed`, `object.legal-hold-changed`, `bucket.config-changed` and `namespace.fence-changed` (SEAM-03 §3.6.6 registry; emitters and payloads §3.18), and the LB adapter's `ReadTimeState` (SEAM-03 §3.16) | guard-set table §3.14.3; OD-LK-04; OD-LK-08 |
| SEAM-04 PF | relocation and reclamation obey protection | INV-LK-27 |
| SEAM-05 IO | calls the publication and destructive guards; `CommitId` and ambiguity resolution | `FenceSet`, `PublishGuardOutcome`, `reconcile(commit_id)` (SEAM-05 §3.25) used by LK reconcile and release (§3.11, §3.12) |
| SEAM-07 S3 | parses lock headers and the token header; error mapping; consumes trusted time in nv-stx-lb for SigV4 skew, presigned expiry and S3 readiness | §3.8, §3.9 (registered `LK_*` names in `x-nv-stx-error-code`), §3.14.2, §3.15.1, §6.2 |
| SEAM-08 RPC | carries presented tokens and `WriterFenceRef` in capabilities | §3.4 |
| SEAM-09 TR | DMA completion and buffer fencing | INV-LK-38 |
| SEAM-10 FFI | native completion status feeds TR fencing; no LK types cross the C ABI | - |
| SEAM-11 TOP | membership and placement epochs | §3.3 registry |
| SEAM-12 NET | outbound reachability to time sources; management listener for lock routes | - |
| SEAM-13 ID | admission generations; strict hardening of system access; custody of lock-token sealing keys as the namespace-scoped `lock-token` ring | §3.3, §3.8, §3.14.4, §3.17 step 5, OD-LK-05 |
| SEAM-14 AUZ | evaluates lock and retention actions; principal identity for owners | `RetentionAuthz`, OD-LK-09 |
| SEAM-15 KEY | key-policy generation in freshness context; lease timing rules; `KeyRef` v1 names the key a clearance covers | §3.15.7, §3.16, §3.18 |
| SEAM-16 EXT | job leases for the sweeper; plugin proposals rechecked | INV-LK-44 |
| SEAM-17 MGT | routes, OpenAPI, nv-stxctl verbs (in the `locks` and `retention` groups, MVP §15 L1077), `lock_ref` encoding | §3.13, §3.15.5 |
| SEAM-18 TEL | audit envelope, ordering and requirement class (every `lk.*` kind A1); redaction; the `lk.*` rows of `schemas/telemetry/audit-kinds.v1.yaml` | §3.19 |
| SEAM-19 DEP | the `[time] servo_owner` configuration key (must match the SEAM-26 ClockServo owner); strict hardening of OS paths | §3.15.1, OD-LK-17 |
| SEAM-20 ERR | error taxonomy and mapping; `schemas/errors/lk.v1.toml`; only registered code names on S3 (SEAM-20 §3.20) | §3.9, §6.2 |
| SEAM-21 ADM | lock-count quota dimension; quota never evades retention | INV-LK-46 |
| SEAM-22 KMS | key-destruction refusal and clearance (guard 2 checks a clearance for the exact `KeyRef`) | §3.18 |
| SEAM-23 CON | desired-state delivery of lock and time policy | §2 |
| SEAM-24 BAK | restore/DR drive LK epoch advance, protective hold and ledger; staging leaves the live namespace serving (OD-BAK-13 (a)); backup `KeyDependency` entries feed the key clearance | §3.17, §3.18 |
| SEAM-25 BIL | billing suspension never bypasses Object Lock | INV-LK-46 |
| SEAM-26 NVP | `ClockQualitySource` adapter (an `nv-stx-provider@nvi-NN-*` process supervised by nv-stx-agent, OD-NVP-02) and the ClockServo ownership registry; owns the semantics of `ClockQualityObservation`, which `nv-stx-types` defines (SEAM-02 §3.7a; SEAM-01 OD-WS-20 (b) = OD-NVP-19 (b)) and `nv-stx-platform` and `nv-stx-locks` re-export (OD-NVP-14) | §3.15, §3.15.1, §3.15.4; OD-LK-24 |

## 12 Open decisions

| ID | Question | Options | Recommended default | Decide by |
|---|---|---|---|---|
| OD-LK-01 | Final writer-lock route and token header names (MVP §7 L564 calls them proposed) | keep `/v1/namespaces/{id}/writer-locks` and `x-nv-stx-lock-token`; rename | Interim (M0 freeze, 6 November 2026): Keep both; ADMIN §9.2 L281 already uses `N/writer-locks` | M0 freeze |
| OD-LK-02 | S3 responses for lock conflicts and retention denials | 409 `OperationAborted`; 503 `SlowDown`; 423; per reference matrix | Interim (M0 freeze, 6 November 2026): 409 `OperationAborted` + `x-nv-stx-error-code` for lock conflicts; retention denials follow the pinned Cloudian/S3 matrix | M0 freeze with SEAM-07/SEAM-20 |
| OD-LK-03 | Meaning of "generation" in the writer-lock record (MVP §6 L475) and "lock generation" in the version record (MVP §6 L474) | record revision; fencing counter; separate lock generation | Interim (M0 freeze, 6 November 2026): Lock record: `record_revision` (CAS); version record: `published_under = WriterFenceRef` | M0 freeze |
| OD-LK-04 | Shared-guard mechanism (MVP §6 L498) for lock record, policy generation and namespace fence without a hot key | SEAM-03 shared/pessimistic guard on read keys; generation drain barrier (pending phase, wait for in-flight operations pinned to the old generation, then activate); write a guard key per publication | Interim (M0 freeze, 6 November 2026): SEAM-03 guard primitive if the pinned TiKV client qualifies it in M0; otherwise the drain barrier for low-write-rate records | M0 (with SEAM-03) |
| OD-LK-05 | Lock-token key custody | namespace-scoped SEAM-13 §3.19 `ServiceSecretRing` (service secret delivered to admitted roles); per-namespace key in namespace-private metadata (wrapped under the namespace key hierarchy when present); KMS-held | Interim (M0 freeze, 6 November 2026): Namespace-scoped SEAM-13 §3.19 ring purpose `lock-token`, delivered only to nv-stx-storage and the nv-stx-agent management host; restore creates a new ring generation; rotation follows §3.8 in ring key IDs (accepted set {`Active`, `VerifyOnly`}; the `VerifyOnly` key retires when unreferenced or when every token sealed under it has expired). One custody for the one token layout (SEAM-02 §3.14 `token_kind` 3), and it never requires nv-stx-kms in the no-KMS profile | M0 freeze (with SEAM-13, SEAM-02) |
| OD-LK-06 | Are retention/legal-hold changes blocked by a writer lock held by another session? | blocked as "relevant metadata change"; not blocked | Interim (M0 freeze, 6 November 2026): Not blocked: protection must remain applicable while an edit session is open; protection changes still use the protection guard | M0 freeze |
| OD-LK-07 | Object Lock writes needing "now" while time is unqualified | reject (retryable); accept with local clock; defer anchoring | Interim (M0 freeze, 6 November 2026): Reject with `LK_TIME_UNQUALIFIED`; extensions and holds proceed | M0 freeze |
| OD-LK-08 | Host of the trusted-time evaluator, home of the time records and admitted source kinds. MVP §6 L424 limits the shared catalog to ownership, routing, placement, budget and aggregate-health records, which does not name time policy | nv-stx-storage; nv-stx-agent; dedicated service. Records: shared catalog; a separate record family in the protected infrastructure domain (MVP §6 L426); per-namespace copies | **Closed (1 November 2026, WP-M0-18 task 8, Gate A): the recommended default.**<br>**Evaluator host:** every nv-stx-storage instance (it makes the expiry decisions) and every nv-stx-lb instance, ingress-only nodes included. The nv-stx-lb evaluator makes no expiry, retention or lock decision and writes no time record; on a node that also runs nv-stx-storage it may read the storage evaluator over the local supervisor channel (§3.15.1).<br>**Records:** SEAM-03 infrastructure families `0x0F`, `0x16`, `0x17` and `0x18`, which nv-stx-lb reads through `ReadTimeState`.<br>**Adapter host:** the `ClockQualitySource` adapter runs in `nv-stx-provider@nvi-NN-*`.<br>**Admitted source kinds ([PROPOSED], §3.15.2):** a closed registry of two kinds. `nts` counts only once the NTS client is qualified in M0; until then a production node has no admitted source and stays `Unqualified`, fail closed (CT-LK-45). `development_test_clock` counts only in development mode, and its values carry `TimeQuality` 3 `TestClock` (§3.15.4), so they can never satisfy a production expiry. `ClockQualitySource`, Firefly and PTP are not source kinds: they stay advisory and never count toward `min_agreeing_sources` (INV-LK-33, INV-LK-34; §3.15.4 step 7; admitting one is OD-LK-24, not in M1). An unknown kind is never admitted and fails closed (INV-LK-47). Source-kind registry approved by the document owner (lane nv-stx), 1 November 2026.<br>The recorded default as it stood: evaluator in nv-stx-storage (where expiry decisions run) and in nv-stx-lb, because SEAM-07 needs trusted time inside nv-stx-lb for CP-021 SigV4 clock skew, presigned `X-Amz-Expires` and S3 readiness (SEAM-07 §3.6.3, §3.26), including on ingress-only nodes that run no nv-stx-storage; where both services share a node, nv-stx-lb may read the storage evaluator's `NodeTimeStatus`/`QualifiedNow` over the local supervisor channel instead of sampling itself; the nv-stx-lb evaluator makes no expiry decision and writes no time record (§3.15.1); record home answered by SEAM-03 §3.4.5: separate infrastructure families `0x0F` TimePolicy, `0x16` TimeFrontier, `0x17` RetentionExpiryBlock and `0x18` NodeTimeStatus in the protected infrastructure metadata domain, outside the minimal catalog, readable by nv-stx-lb through the read-only CP-019 LB adapter operation `ReadTimeState` (SEAM-03 §3.16); the `ClockQualitySource` adapter runs in an `nv-stx-provider@nvi-NN-*` process supervised by nv-stx-agent (SEAM-26 OD-NVP-02); source kinds chosen in M0 (candidate NTS, qualify in M0); fsp01 uses a development source or the test clock. evaluator host and source kinds were the open parts (closed above, 0.4) | M0 |
| OD-LK-09 | Principal equality between management-API acquirer and S3 publisher | same SEAM-14 `PrincipalId`; token alone; SigV4-authenticated lock routes | Interim (M0 freeze, 6 November 2026): Require equal `PrincipalId`; allow lock routes to accept the namespace S3 credential via SigV4 if SEAM-14/17 agree | M0 freeze |
| OD-LK-10 | Tokens for DeleteObjects | one token; comma list; per-key XML element | Interim (M0 freeze, 6 November 2026): Comma list ≤ 16 tokens in the signed header | M0 freeze |
| OD-LK-11 | Expose ownership `transfer` in M1 (MVP §7 L568 names transfer; ADMIN lists no route) | M1 route; internal only; M2 | M1 route `.../transfer` | M1 planning |
| OD-LK-12 | Mode transitions and config cases outside the MVP §7 table: governance→compliance, removing the default rule, enabling Object Lock on an existing bucket, delete-marker protection | per pinned Cloudian release | Interim (M0 freeze, 6 November 2026): Strengthening allowed without bypass; enabling on existing buckets rejected until the matrix confirms | M0 matrix pin, M2 conformance |
| OD-LK-13 | Fan-out of system time events to namespace audit streams (MVP §7 L552) | fan out to every namespace; only lock-enabled; lazy | Interim (M0 freeze, 6 November 2026): Outbox fan-out to namespaces with lock-enabled buckets, one event per state transition | M0 freeze (with SEAM-18) |
| OD-LK-14 | Does namespace suspension advance the epoch? | yes; no | Interim (M0 freeze, 6 November 2026): Yes: suspension fences capabilities (MVP §6 L464); owners reconcile after reactivation | M0 freeze |
| OD-LK-15 | Heartbeat/orphan defaults and a maximum hold time | 10 s/60 s, no max; policy maximum | 10 s/60 s; no product maximum; policy may add one later | M1 measurement |
| OD-LK-16 | Where management lock actions execute | in the nv-stx-agent management host via `nv-stx-locks` + CP-019; forwarded to nv-stx-storage | Interim (M0 freeze, 6 November 2026): In-process in the management host with identical guard code; the database is the only authority | M0 freeze (with SEAM-17) |
| OD-LK-17 | Strict retention hardening scope and whether a non-strict profile exists | one rule set + strict deployment attestation; two product profiles | One product rule set (no API escape ever); `strict` attests OS-level hardening in M2 | M2 |
| OD-LK-18 | Retention period bounds | reference-matrix limits; fixed cap | Interim (M0 freeze, 6 November 2026): 1 day - 36,500 days default period; explicit dates ≤ 100 years ahead, pending matrix | M0 matrix pin |
| OD-LK-19 | Tombstone retention and counter floor | keep tombstones forever; 7-day retention + floor | 7 days (≥ capability TTL) + namespace floor | M1 |
| OD-LK-20 | Identifier widths in the token and digest | follow SEAM-02 | Interim (M0 freeze, 6 November 2026): Follow SEAM-02; layout version bumps if widths differ from 16 bytes | M0 freeze |
| OD-LK-21 | Writer-lock policy modes. MVP §7 L566 defines inherited policy for explicit workflow locking that a child cannot turn off, and says policy never disables ordinary mutation consistency; it does not say whether a mode may reject unlocked writes from standard S3 clients (MVP §7 L564 keeps per-operation serialization for them) | `off`/`optional` only; add `required`; `required` limited to prefixes | Interim (M0 freeze, 6 November 2026): Keep `off`/`optional`/`required` with `required` opt-in per scope and visible in the S3 conflict response; confirm against the Nasuni-style inherited policy target (MVP §7 L560) and the reference matrix | M0 freeze |
| OD-LK-22 | Evidence that the old authority is fenced before DR promotion (MVP §7 L572; ADMIN §9.4 L318, L320) | old cluster acknowledges the fence at a stated epoch; independent revocation of the old members' admission and credentials plus expiry of their bounded leases; out-of-band power-off evidence; operator attestation alone | Accept the first three (the three kinds of SEAM-24 §3.15.3), each recorded by an independent authority with a security-administrator approval that is not the requester (same default as SEAM-24 OD-BAK-19); never operator attestation alone, which cannot fence a partitioned old cluster | M1 (with SEAM-24, SEAM-13) |
| OD-LK-23 | Value of the SEAM-02 §3.14 envelope `scope_generation` for `token_kind` 3. SEAM-02 names `EndpointGeneration` for data tokens, but an endpoint alias change would then invalidate every lock token and orphan every held lock at its next heartbeat, while the epoch that should invalidate lock tokens is `NamespaceEpoch` | `NamespaceEpoch` at issue; `EndpointGeneration` as for other data tokens; zero (unused) | Interim (M0 freeze, 6 November 2026): `NamespaceEpoch` at issue, repeated in the encrypted payload and compared there (§3.8 step 5); SEAM-02 §3.14 records the per-kind meaning | M0 freeze (with SEAM-02) |
| OD-LK-24 | May an authenticated clock-quality source (for example authenticated PTP reported through `ClockQualitySource`) ever count toward qualified time? The architecture forbids an observation from setting a retention frontier or independently advancing retention authority and leaves suitability to the trusted-time authority, adding that accurate PTP is not automatically authenticated, rollback-resistant time (CPD §4 L180; ADMIN §9.7 L364; NVI §2 NVI-08 L67) | (a) never: observations only widen uncertainty, mark discontinuity and raise alarms (§3.15.4 step 7 baseline); (b) admit a qualified authenticated, rollback-resistant clock-quality source kind through `S/time-policy` `sources`, still bound by `min_agreeing_sources`, the frontier and the peer check | (a) in M1: not admitted; reconsider (b) only once such a source kind is qualified together with the OD-LK-08 source-kind selection | M2 (with SEAM-26) |
| OD-LK-25 | (0.6) The lb's `QualifiedNow` source before `TrustedClock`. nv-stx-lb needs qualified time for CP-021's SigV4 skew check (SEAM-07 §3.6.3). OD-LK-08 (closed) puts a `time::Evaluator` there, but none exists yet, and §3.15.6's `development_test_clock` is a source kind of that evaluator, so the lb cannot use it without one. WP-D0-16 P5-3d-2 needs a bed answer now. Tag ruled by the XO, 5 November 2026: the highest OD-LK anywhere was OD-LK-24 | (a) a bed-only system-clock producer: the host realtime clock ±1 s, `clock = "system-bed"`, only in a `bed-file-identity` build on a `dev-<id>` trust domain, for exactly two head-time uses (the SigV4 skew check, and the credential-validity checks reading the same interval: SEAM-07 §3.9 binding check 3 and the lb grant cache's `not_after_ms` bound; both only refuse, never extend anything, never a lease, retention, Object Lock, writer lock or publication guard), with host clock sync a hard dependency enforced by the P5-3d-5 bed launcher (§3.15.6), refused at start otherwise (exit 78, `LbConfigError::BedClock`, carrying the SEAM-19 §6 name `DEP_CONFIG_INVALID`, which is not yet registered in SEAM-20, and an error log naming OD-LK-25), never a fallback; (b) §3.15.6 `development_test_clock` once the lb hosts an evaluator (OD-LK-08); (c) no producer, so the lb answers 503 for every signed request until `TrustedClock` | Interim (M0 freeze, 6 November 2026): (a), as a named exception to §3.15.4 rule 8, never a relaxation of it. It goes away with SEAM-06's `TrustedClock` producer, and production builds have no producer until then. The document owner (lane nv-stx8) made the call, nv-stx (non-author) reviews, and the XO set the conditions on 5 November 2026. See OD-LK-08 | With SEAM-06's `TrustedClock` producer; M0 at the latest |

## 13 Change protocol

[ARCH] Changes to §4 contract decisions update the architecture plan and affected companion contracts in the same change (MVP §4 L349). [PROPOSED] A change to this seam changes, in the same commit or PR (see router skill `nv-stx-seams`):

1. This document (version, changelog, affected INV/CT/OD rows; IDs append-only, retired IDs marked "Retired").
2. `crates/nv-stx-locks/**` and `SEAM_VERSION`.
3. Every site found by `grep -rn "SEAM-06" crates providers plugins services tools` that the change affects (kernel guards, CP-019 key families, CP-021 header handling, management routes, CP-017 guard, sweeper job).
4. `schemas/records/lk/**`, `schemas/formats/lk/lock-token.v1` and its golden envelope vectors, `schemas/openapi/lk-*.json`, `schemas/errors/lk.v1.toml`, and the `lk.*` rows of `schemas/telemetry/audit-kinds.v1.yaml` (SEAM-18 §3.6), with `details` schemas named in the `details_schema` column.
5. Neighbour documents whose interface rows change: SEAM-01 (`layers.toml` edges, OD-WS-20), SEAM-02 (fencing newtypes, `WriterFenceRef`, `LockSessionId`, envelope `token_kind` 3, lifecycle states and the `dr_fenced` reason, `ClockQualityObservation` declaration §3.7a), SEAM-03 (record families and tags, guard, outbox classes, `ReadTimeState`, `SupersedingEnvelope` and `key_ref` reads for the key clearance), SEAM-05 (guard call sites, `reconcile(commit_id)`), SEAM-07 (headers, errors, trusted time in nv-stx-lb), SEAM-13 (`lock-token` ring), SEAM-15/SEAM-22 (`KeyRef` in `KeyRetentionClearance`), SEAM-17 (routes, `locks`/`retention` CLI verbs), SEAM-18 (events, requirement class), SEAM-19 (`[time] servo_owner`), SEAM-20 (codes, kinds), SEAM-24 (restore steps, `fence_state` names, backup key dependencies, DR fence evidence OD-BAK-19), SEAM-26 (clock observations, adapter process, ClockServo owner, `ClockQualityObservation` semantics).
6. `tests/scenarios/lk-*` real-card scenarios and `crates/nv-stx-testkit/` fixtures.
7. `.claude/skills/nv-stx-seam-locking-fencing/SKILL.md` when the enforcement checklist changes.

## 14 Source trace

| Requirement / statement | Citation |
|---|---|
| Kernel owns fencing, protection guards, publication coordination | MVP §1 L12; MVP §20 L1435-L1436; MKT §1 L35; CPD §2 L79 |
| Locks outside LB; LB restart keeps lock state; LB stateless | MVP §1 L34; MVP §3 L236; MVP §12 L852-L854; MVP §18 L1309 |
| Locks namespace-qualified; never merge namespaces | MVP §1 L40; MVP §7 L536 |
| First MVP proves retention and writer-lock enforcement | MVP §1 L42 |
| TiKV holds namespace-enforced locks, broker-only | MVP §3 L167 |
| One owner per clock | MVP §3 L212; NVI §4 L142 |
| Development keeps lock/retention contracts | MVP §3 L230-L232; PDE §3 L64 |
| Breakpoints do not suspend leases | MVP §3 L252; PDE §5 L119; DIST §2.1 L63 |
| Authorization expiry fences roles | MVP §3 L278 |
| Worker authority change: fresh process, fenced grants and DMA | MVP §4 L312 |
| FreshnessProvider baseline and hooks | MVP §4 L329, L341; CHECK §Local Anchor Table L152; COV §9 L225; COV §10 L240, L243 |
| Unknown required profiles rejected; versioned formats | MVP §4 L333, L339 |
| Change rule | MVP §4 L349 |
| M1 proves pessimistic locking, ambiguous commits | MVP §6 L395 |
| MVCC GC separate from object pins; one fenced GC coordinator; Test 32 | MVP §6 L403-L405; CHECK §H1 L56; CPD §4 L159; MVP §18 L1339 |
| Every lock carries verified ownership | MVP §6 L413 |
| Catalog has no object-lock state; catalog unavailability | MVP §6 L424, L426 |
| Reuse sequence | MVP §6 L428; CPD §1 L63; MKT §3 L88 |
| Lock tokens not replayable cross-namespace | MVP §6 L450 |
| Suspension fences; locked versions block teardown | MVP §6 L464 |
| Restore: new fencing generation, locks blocked | MVP §6 L466 |
| Version/retention and writer-lock record families | MVP §6 L474-L475 |
| Shared guard against write skew | MVP §6 L498 |
| Quorum loss stops mutations | MVP §6 L500 |
| Global locking delivery M1/M2 | MVP §7 L515; COV §2 L43 |
| Hardened retention operations | MVP §7 L517 |
| DeleteObjects per-object checks | MVP §7 L522; CPD §3 L111 |
| Exact keys | MVP §7 L528 |
| Cloudian functional target | MVP §7 L534-L536; CHECK §External Anchor Table L238-L241 |
| Six Object Lock operations and validation | MVP §7 L540; COV §2 L43 |
| GOVERNANCE, COMPLIANCE, legal hold rules | MVP §7 L544-L546 |
| Versioning required; delete markers keep protection | MVP §7 L548 |
| Storage beside version; same concurrency protocol; pins | MVP §7 L550 |
| Trusted time, audit of clock and lock actions | MVP §7 L552 |
| Certified hardening intent | MVP §7 L554 |
| Backup/restore preservation; unsupported fields | MVP §7 L556 |
| Writer-lock semantics, whole-object only | MVP §7 L560 |
| Lock identity and authority | MVP §7 L562 |
| Management operations, signed header, conflict response | MVP §7 L564 |
| Lock policy inheritance | MVP §7 L566; COV §2 L69 |
| Publication rechecks; all entry points | MVP §7 L568 |
| Orphan handling, release rule, DMA fencing | MVP §7 L570 |
| 64-node authority, DR promotion | MVP §7 L572 |
| COPY rules | MVP §9 L590; MVP §10 L657 |
| Pin writer fence; recheck at publication | MVP §9 L592, L596 |
| Multipart and crash states | MVP §9 L599-L601 |
| Capabilities carry writer fencing counter | MVP §9 L613 |
| Old key versions retained; rollback cannot bypass retention | MVP §10 L680, L742 |
| GC guard | MVP §10 L746-L750; CPD §4 L157; COV §4 L117 |
| Ownership belongs to client session | MVP §12 L830 |
| Workers revalidate | MVP §12 L874 |
| Worker filter by fencing epoch | MVP §12 L892 |
| Metadata fencing cannot stop DMA | MVP §12 L928; CONF §6 L306 |
| Local/remote identical fencing | MVP §12 L938 |
| Lock operations routed to metadata path | MVP §12 L965-L967 |
| Reject old epochs; ambiguous retry | MVP §12 L969-L971 |
| Epoch model; partitioned nodes | MVP §12 L973 |
| Typed authorization bound to generation | MVP §13 L977 |
| Kernel owns recovery fencing | MVP §14 L997; MVP §20 L1475, L1498; CPD §3 L123 |
| Protection replay order | MVP §14 L1005 |
| Recovery ordering not wall clock | MVP §14 L1007 |
| Restore staging, protective hold, ledger, epoch | MVP §14 L1011-L1013; ADMIN §9.4 L317-L318; COV §2 L54 |
| Desired state cannot weaken retention | MVP §15 L1027 |
| No admin bypass; break-glass | MVP §15 L1045, L1071; ADMIN §2 L87; ADMIN §3 L106 |
| Log redaction; audit set | MVP §16 L1089-L1091 |
| Firefly advisory only | MVP §16 L1107 |
| Rebuild fencing and quarantine | MVP §17 L1199-L1208 |
| Lock test axis and mandatory tests | MVP §18 L1251, L1298-L1303, L1309, L1325 |
| KMS key retention tests | MVP §18 L1319-L1321 |
| Lock enforcement before customer data | MVP §18 L1364; MVP §21 L1584 |
| Kernel recheck for plugin proposals | MVP §20 L1494; MKT §9 L412, L426, L440 |
| Debugging does not extend leases | MVP §20 L1534 |
| Stage definitions | MVP §21 L1554-L1584; PDE §7 L139-L154 |
| Requirement follow-up 3 | MVP §22 L1627 |
| Cloudian reference pin; no SMB/mutex assumption | MVP §23 L1680 |
| Locks independent of transforms | MVP §23 L1704 |
| Management bucket ops use same retention checks | ADMIN §1 L15 |
| User deletion, quota lowering, billing suspension | ADMIN §2 L91; ADMIN §6 L214-L216; ADMIN §7 L239 |
| Idempotency, revisions, secrets once | ADMIN §3 L97-L102 |
| Writer-lock routes | ADMIN §4 L151; ADMIN §9.2 L281 |
| Opaque references, path expansions | ADMIN §9.1 L269-L271 |
| Time routes and rules | ADMIN §9.4 L313; COV §2 L67 |
| Recovery API cannot bypass | ADMIN §9.4 L320 |
| ClockQualitySource limits | ADMIN §9.7 L364; NVI §2 NVI-08 L67; NVI §3 L133; CPD §4 L180; MKT §9 L451 |
| Provider processes run separately from the management supervisor | ADMIN §1.1 L44 |
| Proposed `nv-stxctl` command groups include `locks` and `retention` | MVP §15 L1077 |
| Hooks cannot weaken Object Lock | MKT §6 L201, L209-L210, L230-L234, L247 |
| Disable keeps Object Lock | MKT §4 L161-L165; MVP §20 L1511 |
| Process death is not DMA completion | MKT §5 L188; MKT §11 L547 |
| Dispositions cannot undo holds | MKT §9 L342; ADMIN §9.2 L287 |
| Development mode never waives Object Lock | MKT §11 L525; CPD intro L25; COV §3 L81 |
| Stale workers cannot publish | MKT §16 L716; MKT §17 L748 |
| Lifecycle rechecks | CPD §3 L117; COV §4 L104 |
| Node recovery credentials limits | CPD §1 L49; MKT §9 L283 |
| Workspace reset not deletion API | PDE §2 L37 |
| Test-clock scenarios; Object Lock scenarios | PDE §5 L125; PDE §6 L129 |
| Plugin forms cannot disable retention | PCFG §5 L109 |
| Confidential layer reuse, witness, protected time | CONF §1 L15; CONF §1.1 L39-L42; CONF §1.3 L66-L76; CONF §8 L326-L337; CONF §13.3 L503-L505; CONF §14 L535-L569; CONF §15.2 L625-L629 |
| EnforcementProposal cannot reduce retention | NVI §3 L130 |
| Single write authority; multi-cluster separate | FUTURE-FEATURES FF-005 L84; AI-DATA-FACTORY-FEATURE-GAPS §4 L262 |
| Cache/dataset pins never override retention | FPC §5 L94; FPC §6 L106; FUTURE-FEATURES FF-002 L66; FUTURE-AI-DATA-CENTER-PLAN §6 L91 |
| Placement hints never change fencing outcome | MVP §18 L1307 |
| Locality never changes locking rules | MVP §12 L967; MVP §18 L1312 |
| Embedded DPU restart drains and fences | MVP §19 L1398 |
| Provider removal keeps runtime fencing; auth-provider disable fences callbacks | MVP §20 L1420, L1428; MKT §3 L129 |
| Protection keyed by immutable record IDs | MVP §23 L1764 |
| Restore isolates neighbours; replayed recovery cannot revive ownership | MVP §6 L434; MVP §18 L1300; ADMIN §9.4 L317-L318 |
| Quota grant reclaim only after fencing | MVP §6 L458; ADMIN §6 L214 |
| Clock ownership, NVIDIA trusted-time qualification, bounded clock observations | MVP §3 L212; MVP §18 L1360; MVP §20 L1540; NVI §6 L176; COV §5 L143 |
| Kernel-defined transitions; plugin rights include retention; revocation keeps holds | MKT §9 L425; MKT §4 L155; MKT §3 L125; MKT §6 L245; MKT §7 L261; MKT §10 L503; MKT §13 L667; MKT §14 L685; ADMIN §5 L176; ADMIN §4 L141; COV §2 L42; COV §5 L132; PCFG §4 L91; FPC §4.1 L66 |
| Confidential freshness, admin limits and lease time | CONF §2 L95; CONF §5 L163; CONF §5.2 L196; CONF §5.3 L210; CONF §5.6 L243, L249; CONF §5.7 L282 |
| Durable writes precede publication; fencing covers the stated races | CHECK §Reviewed Areas L101 |
| Dev card has no time sync, single card, NVMe-oF data disk, port-to-port loopback, thermal limits | brief §6; PDE §2 L42-L45 |

## Changelog

<!-- nv-stx:seam-changelog begin (generated: add a fragment under PLANS/architecture/seams/changelog/SEAM-06/, then the train's stamp PR runs `cargo xtask seam-stamp`; never edit this block) -->
| Version | Date | Change |
|---|---|---|
| 0.1 | 31 October 2026 | Initial draft |
| 0.1 | 31 October 2026 | Verification pass: corrected Object Lock header placement for multipart (CreateMultipartUpload, not CompleteMultipartUpload); added lock generations to `FreshnessReadContext` (MVP §4 L341) and fixed the `FreshnessProfile` sketch; restore now jumps fencing counters as well as epochs; DR promotion no longer accepts operator attestation alone (OD-LK-22); destructive decision table made time-uncertainty an explicit deferring verdict; concrete lock-token key rotation rule and `token_key_generation` record field; retagged [ARCH]/[PROPOSED] mixes (INV-LK-18, -19, -26, -37, -47; authorization ordering; missing-epoch rule; HAProxy row); added INV-LK-48..50, CT-LK-41..44, OD-LK-21..22; stage table states fsp01 limits (NVMe-oF disk, one card, loopback RDMA, thermal, no BF4); coverage of rebuild, MVCC GC coordinator, plugin, confidential and future-provider rules |
| 0.1 | 31 October 2026 | cross-seam audit fixes: lock token moved into the SEAM-02 §3.14 scoped-token envelope (`token_kind` 3, AEAD, 210 B / 280 chars, no `nvstxlk1.` prefix) with keys from the namespace-scoped SEAM-13 §3.19 `lock-token` ring (OD-LK-05 default changed; OD-LK-23 added for `scope_generation`); `WriterFenceRef`, `LockSessionId` and the LK generation newtypes stated as SEAM-02 types, `FenceSet` kept in `nv-stx-locks`; `OperationId` replaced by SEAM-05 `CommitId` in `writer-lock.v1`, reconcile and `ProtectionChangeEvent`, with in-doubt resolution through `reconcile(commit_id)`; `KeyRetentionClearance` now names one SEAM-15 `KeyRef` and is computed from RecordDirectory `key_ref`, `SupersedingEnvelope` and SEAM-24 backup dependencies; `fence_state` mapped to SEAM-02 lifecycle states (`restoring` merged into `promoting{restore_id}`, `fenced` = `Suspended`/`dr_fenced`) and restore staging no longer stops the live namespace (SEAM-24 OD-BAK-13 (a)); `time::Evaluator` placed in nv-stx-lb for CP-021 (OD-LK-08); S3 `x-nv-stx-error-code` carries only registered `LK_*` names; `ClockQualityObservation` re-exported from `nv-stx-platform` (SEAM-26 OD-NVP-14); schema files renamed to `schemas/errors/lk.v1.toml` and `schemas/telemetry/audit/lk-events.v1.json` |
| 0.1 | 31 October 2026 | Cross-seam reconciliation: LK newtypes stated as SEAM-02 `NonZeroU64` generations (`LockTokenKeyGeneration` `NonZeroU32`) and `LockSessionId` as `TypedId` kind `0x0023` `ls`, "as amended" wording removed; §6.2 and the §3.8/§3.9 renderings aligned with SEAM-20 §3.6/§3.20/§3.21 kinds (new Kind column; `LK_LOCK_REQUIRED` management 428, `LK_NAMESPACE_EPOCH_STALE` S3 503, `LK_LOCK_RECOVERY_BLOCKED` S3 400 `InvalidRequest`, `LK_UNSUPPORTED_RECORD` and `LK_UNSUPPORTED_LOCK_FIELD` 501, `LK_EXPIRY_BLOCKED` management 503, `LK_TOKEN_INVALID` always 400 `InvalidArgument`, foreign-namespace tokens included); SEAM-03 family tags cited (namespace `0x03`, `0x0C`, `0x0F`, `0x11`, `0x12`, `0x18`; infrastructure `0x0F`, `0x16`-`0x18`), record-home part of OD-LK-08 answered and `ReadTimeState` cited; outbox classes named (`lock.changed` with `LockChangeEvent`, `object.retention-changed`, `object.legal-hold-changed`, `bucket.config-changed`; `namespace.fence-changed` requested from SEAM-03); `ClockQualityObservation` re-exported from `nv-stx-types` with no `nv-stx-locks` → `nv-stx-platform` edge (SEAM-01 OD-WS-20 (b)); `lk.writer_lock.acquire_denied` and `lk.protected_delete.denied` are A1 and audit kinds are `lk.*` rows of SEAM-18 `audit-kinds.v1.yaml` (no `lk-events.v1.json`); `nv-stxctl` verbs moved to the `locks` and `retention` groups (MVP §15 L1077); interim DR fence evidence = the three SEAM-24 §3.15.3 kinds with non-requester security-administrator approval (OD-LK-22 default aligned with OD-BAK-19); `ClockQualitySource` adapter runs in an `nv-stx-provider@nvi-NN-*` process supervised by nv-stx-agent and the ClockServo owner is the SEAM-26 registry owner matched by SEAM-19 `[time] servo_owner`; §3.15.4 step 7 split into [ARCH] (no frontier, no independent retention authority, authority decides suitability) and [PROPOSED] baseline (observations never qualify), new OD-LK-24 |
| 0.1 | 31 October 2026 | Cross-seam adjudication: `fenced{successor_ref}` now cites the SEAM-02 §3.15 `suspension_reason = dr_fenced` and DR-fence transition (no longer "requested"); `reactivate` and restore promotion are refused while it is set, and the exit is SEAM-02 OD-DM-21 (default: only through delete), which replaces the undefined "explicit reconciliation (OD-LK-22)" |
| 0.1 | 31 October 2026 | Cross-seam adjudication: the §3.18 clearance scan names its backup source as the SEAM-24 §3.12.1 MD index `0xB0` kind `0x0B` `BackupKeyDependency`, whose entries only kernel-verified thinning removes (SEAM-22 §3.20 guard 3, no operator override); no ID renumbered |
| 0.1 | 31 October 2026 | Cross-seam adjudication with SEAM-03: `namespace.fence-changed` is now registered in the SEAM-03 §3.6.6 class registry ("requested" wording removed in §3.14.3, §3.18 and §11); its trigger is stated as every NamespaceFence `0x0F` write, including `lock_token_key_generation` changes and `lock_counter_floor` raises (§3.12 tombstone GC, §3.17 step 2); a tombstone-GC floor raise emits it and carries the touched WriterLock keys |
| 0.1 | 31 October 2026 | Cross-seam convergence round 1: `fenced{successor_ref}` mapped to SEAM-02 `suspension_reason = dr_fenced` with the OD-DM-21 exit (§3.17, §11); key clearance reads the SEAM-24 `BackupKeyDependency` index with no operator override (§3.18); `ReadTimeState` cited as SEAM-08 C2 method 9 returning SEAM-03 §3.5-headed values that `time::Evaluator` decodes (§3.15.1); `namespace.fence-changed` registered in SEAM-03 §3.6.6 with its full `0x0F` trigger (§3.14.3, §3.18, §11); no LK OD added or closed, no ID renumbered |
| 0.1 | 1 November 2026 | D25-D29 sweep (lane nv-stx, doc owner): `CLOCK_BOOTTIME` qualification names the D26 pin (BSP 4.16.0, kernel 6.8.0-1030-bluefield); the §9 DEV-1 row follows D25 (`card-guard` heartbeat, throttle-signal pull-back, soak allowed); version unchanged (editorial, no contract change) |
| 0.2 | 1 November 2026 | Trusted-time value types (lane nv-stx, WP-M0-18, for SEAM-22 `decide_lease`, WP-M0-16 task 3). §3.15.4 sketched `QualifiedNow` but left its parts undefined (`TimeEvidenceId` was in no registry; `UnixMillis` and `TimeQuality` were named only as i64/u8; `TimeUnavailable` had no shape). Now [PROPOSED]: `UnixMillis` (i64 ms, UTC, checked arithmetic); `TimeQuality` codes 1 `Qualified`, 2 `Unqualified`, 3 `TestClock`, others refused; `TimeEvidenceId` (`NonZeroU64`, the evaluator's round, a SEAM-06 scalar, not a SEAM-02 ID kind); `QualifiedNow` fields private, built only through `new` (refuses `lower > upper`), with the two protective comparisons `definitely_reached` (`lower ≥ t`), `definitely_after` (`lower > t`) and `possibly_reached` (`upper ≥ t`), checked `UnixMillis` arithmetic and a 48-byte DM-CBE encoding with an independent golden vector (embedded in SEAM-22 `LeaseProposal` and `LeaseRecord`) that SEAM-06, SEAM-07 and SEAM-22 rows already describe; `TimeUnavailable { state }` with `TimeState` and `BlockReason` from the §3.15.3 alarms. The §3.15.3 diagram blocks on peer disagreement while §3.15.4 step 6 raises `RetentionExpiryBlock`; both stand (`BlockReason::PeerDisagreement` for the node state, the block record for expiry), and the evaluator work settles which step 6 drives first. `TrustedTime` code waits for the evaluator. New CT-LK-47; INV-LK-35 cites it. Implemented in `crates/nv-stx-locks/src/time.rs` (`SEAM_VERSION` 0.2). No [ARCH] statement changed |
| 0.3 | 1 November 2026 | Citation fix from the WP-M0-07 retro gate on #166 (lane nv-stx, WP-M0-18). The §3.15.4 `TimeQuality` row and the `nv-stx-locks::time` decode tags cited INV-LK-42 for strict decoding, but INV-LK-42 is the quorum-loss rule, and no invariant stated that a decoded trusted-time value passes its constructor's rules (INV-LK-37 covers missing fencing values, INV-LK-47 reads unknowns as held or protected). New INV-LK-51 [PROPOSED], proved by CT-LK-47 (unchanged); the `TimeQuality` row and the DM-CBE paragraph cite it, and the three decode sites in `crates/nv-stx-locks/src/time.rs` carry it (`SEAM_VERSION` 0.3). No behaviour, layout, CT or OD change; no [ARCH] statement changed |
| 0.4 | 1 November 2026 | Gate A pass, WP-M0-18 task 8 (lane nv-stx5, with lane nv-stx as document owner). OD-LK-08 closed at its recommended default, as the §12 row now records: evaluator host every nv-stx-storage and nv-stx-lb instance (lb makes no expiry decision and writes no time record); records in SEAM-03 infrastructure `0x0F`, `0x16`, `0x17`, `0x18`, read by lb via `ReadTimeState`; adapter host `nv-stx-provider@nvi-NN-*`. Admitted source kinds [PROPOSED]: the §3.15.2 `kind` registry is closed, `nts` (counts only after M0 NTS-client qualification; until then production stays `Unqualified`, CT-LK-45) and `development_test_clock` (development mode only; `TimeQuality` 3 `TestClock`, never a production expiry); `ClockQualitySource`, Firefly and PTP stay advisory and never count toward `min_agreeing_sources` (INV-LK-33, INV-LK-34, §3.15.4 step 7, OD-LK-24); an unknown `kind` is never admitted (INV-LK-47). The source-kind registry was approved by the document owner (lane nv-stx). §3.15.1 heading and the §3.15.2 `kind` cell updated; `SEAM_VERSION` 0.4. No new INV, CT or OD; no [ARCH] statement changed |
| 0.5 | 3 November 2026 | D37 step 2a (lane nv-stx, document owner; HELD, with SEAM-02 0.26 and SEAM-03 0.20), from the operator directives of 3 November 2026 (S3 Object Lock moves to the provider with versioning) and the XO's correction of #512. §3.14.1: `version-protection.v1` moves to the versioning/lock provider, and core no longer stores it. Its retention, legal-hold, protection-generation and lock-configuration rows travel in the provider's opaque `ProviderAttachment` (SEAM-03 R5, field 64). `published_under` (the writer-lock fence) stays core as an immutable ObjectVersion row. The header's `version-protection.v1` path is marked as moved. The rest of §3.14 and its INV-LK rows are re-homed in D37 step 2b. No INV, CT or OD added, retired or renumbered; no [ARCH] statement changed; no code reads or writes the moved rows. `SEAM_VERSION` 0.5 |
| 0.6 | 5 November 2026 | WP-D0-16 P5-3d-2 (lane nv-stx8, the document owner; HELD for nv-stx as the non-author SEAM-06 reviewer, the XO's ruling Q4 and its conditions of 5 November 2026; the version is fixed at the rebase that ends the draft). Opens **OD-LK-25**, the lb's `QualifiedNow` source before `TrustedClock`. Tag assigned by the XO: the highest OD-LK anywhere was OD-LK-24. Default (a): a bed-only system-clock producer, a named exception to §3.15.4 rule 8 and never a relaxation of it. Alternatives (b) §3.15.6 `development_test_clock` once the lb hosts an evaluator (OD-LK-08) and (c) no producer; decide with the `TrustedClock` producer, M0 at the latest. **§3.15.4:** a note at the value types saying a bed producer of `QualifiedNow` exists only under OD-LK-25 (host realtime ±1 s, `clock = "system-bed"`, `bed-file-identity` build plus a `dev-<id>` trust domain; exactly two head-time uses, the lb's SigV4 skew check and the credential-validity checks reading the same interval (SEAM-07 §3.9 binding check 3, the lb grant cache's `not_after_ms` bound), both of which only refuse, credential validity at or past `upper`, and never extend anything; never a lease, retention, Object Lock, writer lock or publication guard; no time record; a host clock error moves bed credential expiry by at most that error (fix round 1, SECURITY MED-1, XO GO of 5 November 2026)); rule 8 names that one exception and its fail-closed refusal (exit 78, `LbConfigError::BedClock`, the SEAM-19 §6 name `DEP_CONFIG_INVALID`, not yet registered in SEAM-20, an error log naming OD-LK-25 and the refused domain; no producer and 503 without the feature; nothing falls back to the system clock). **§3.15.6:** why `development_test_clock` is not used (an evaluator source kind, and the lb has no evaluator yet), and host clock sync as a hard dependency of the exception (XO ruling, 5 November 2026): chrony or ntp synced and the offset under 500 ms, checked at launch and periodically, the bed refusing on loss of sync, tested both ways; owned by the P5-3d-5 bed launcher (lane nv-stx2), not implemented in nv-stx-lb. The OD-LK-25 row states that the start refusal carries the SEAM-19 §6 name `DEP_CONFIG_INVALID`, not yet registered in SEAM-20. The producer's monotonic clock is `CLOCK_BOOTTIME` through `MonotonicClock`, as the trait specifies (no `Instant` fallback). README §9 and the OPEN-DECISION-SCHEDULE gain the OD-LK-25 row (own lines only, SEAM-01 INV-WS-47). No INV or CT added, retired or renumbered; no [ARCH] statement changed; `nv-stx-locks` code is unchanged (the producer is in nv-stx-lb, `src/pipeline/clock.rs`, tagged `// SEAM-06 OD-LK-25`) |
| 1.0 | 6 November 2026 | M0 freeze (operator decision 7b.2, 6 November 2026; WP-M0-23; `PLANS/implementation/M0-FREEZE-D20-BATCH.md`): the document as on main is the frozen 1.0 contract. The 18 open decide-by-M0 ODs of §12 take their recorded default as the interim contract (D20 batch, F51 form "Interim (M0 freeze, 6 November 2026): …"; the default text is unchanged). Header: schema paths not yet created move to the "Planned schemas" row; the Version and Status rows say frozen, no longer draft. No section, ID, code or default changed |
| 1.0 | 8 November 2026 | Lane nv-stx3's pilot rows of merged #1153: a pointer in §3 to SEAM-13 §3.6 for the wall-clock redeem and expiry checks. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 19 November 2026 | Daily docs 20261119: §3.18, the `KeyRetentionClearance` refusal cause, recorded as built (SEAM-06 owner nv-stx8's ruling of 17 November 2026, model A with a typed cause; code #2826, KMS half). Any retained dependency means the kernel issues no clearance, as §3.18 and SEAM-24 INV-BAK-28 already say; the issuer's answer is `ClearanceAnswer = Result<KeyRetentionClearanceView, ClearanceRefusal>` with `ClearanceRefusal { NotIssued, BackupDependency, BackupCoverageUnknown, RetainedRecords, Uncertain }` (`crates/nv-stx-kms-core/src/destroy.rs:79`): `BackupDependency` is CP-019 `backup_dependency_in` answering `Found` (a `0xB0` kind `0x0B` row names the `KeyRef`), `BackupCoverageUnknown` is its `Unknown` (no BackupCoverage row, or one that does not read), `RetainedRecords` is a RecordDirectory entry or SupersedingEnvelope still depending on the `KeyRef`, `Uncertain` is a namespace `protection_state` of `uncertain` (§3.17), and `NotIssued` is no clearance reaching the KMS. An issued clearance carries `data_backups: BackupDependencyRead`, which only ever says `None`. The kernel issuer half is not on main: `nv-stx-kms` passes `Err(NotIssued)` (`services/nv-stx-kms/src/admin.rs`), so every destroy stays refused. The KMS mapping of each cause is SEAM-22 1.0-09. No new INV, CT, OD or error code; clarified in place at 1.0. [PROPOSED] |
<!-- nv-stx:seam-changelog end -->
