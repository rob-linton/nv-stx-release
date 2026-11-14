# SEAM-24 Backup, PITR, restore and namespace export

| Field | Value |
|---|---|
| Seam ID / slug / code | SEAM-24 / backup-recovery / BAK |
| Version | 1.0 (frozen at M0, 6 November 2026, D20 batch) |
| Status | Frozen at 1.0 (M0, 6 November 2026, D20 batch): [ARCH] items are architecture decisions; [PROPOSED] items are the frozen contract; a decision not yet taken carries its Interim default (§12) |
| Date | 4 November 2026 |
| Guarding skill | `.claude/skills/nv-stx-seam-backup-recovery/SKILL.md` |
| nv-stx services and tools involved | **nv-stx-storage** (hosts the kernel `protection` module that owns source pins, checkpoint acceptance, RPO behaviour, restore authority and recovery fencing; its extension host admits and dispatches to the CP-005 provider process, `nv-stx-provider@cp-005`, which runs beside it on storage cards; serves encoded record fetch, snapshot leases and the outbox through CP-019/CP-014; runs the synchronous remote-commit and protection-ledger pre-acknowledgement gate). **nv-stx-agent** with its built-in management host (serves `N/backup-policies`, `N/backups`, `N/restores` and the proposed export/import routes, owns the long-running restore/export/import operations, receives signed desired state whose backup part arrives through the cluster authority (SEAM-23 §3.15.2), hosts `/v1/recovery/control-state` for privileged infrastructure recovery; its node agent enrolls replacement cards used as restore targets). **nv-stx-kms** (only when a selected feature needs keys: keeps key versions needed by retained backups, issues `backup-wrap` leases to the `BackupWorker` role, recovers namespace key versions for a restore target). **nv-stx-verifier** (device verifier and service-admission workers; name [PROPOSED] decision, named by product owner 31 Oct 2026 (the architecture does not name it); admits the restore-target cluster's storage and CP-005 service identities for the namespace role before key leases or promotion; never approves its own requester). **nv-stx-lb** (carries the extra latency of the synchronous remote-commit profile on S3 acknowledgements; applies the SEAM-21 `ThrottleSignal` (`BackupLag`) of the lag-throttle policy and renders `ADM_THROTTLED` as S3 `503 SlowDown`; drops placement caches and rejects old epochs after promotion). **nv-stx-console** (headless console backend; name [PROPOSED] decision, named by product owner 31 Oct 2026 (the architecture does not name it); no backup role: backup policy is cluster-authority state that a console client changes only through the cluster API (SEAM-23 §3.15.2, OD-CON-10); never marks DR fencing; stores no backup data, manifests, policy or keys). **Extension host and plugin workers** (binding records, processing state, receipts, lineage, jobs and private binding state are backed up and restored suspended; workers never touch a repository). **nv-stxctl** (`backup` command group over the same API). **nv-stx-plugin** and the **PDK MCP adapter** (`tools/pdk-mcp/`: DEV-3 CP-005 scenarios, interrupted-backup and restore fault runs on the development card). Third parties: **TiKV/PD** (snapshot reads, MVCC leases, transactional whole-deployment backup/restore as privileged infrastructure recovery only), **backup destinations** (another nv-stx cluster as the reference target, or a qualified third-party S3), external HSM/KMS behind nv-stx-kms when selected |
| Owning crates | `crates/nv-stx-backup/` (crate name proposed by SEAM-01 §3.1, OD-WS-08; L2, `#![forbid(unsafe_code)]`, portable: every BAK type, the `RecoveryProvider` trait and `nv-stx.recovery.v1` messages, `CheckpointProposal`, the pure acceptance rules, repository object codecs, backup manifest, export stream, protection-ledger entries, restore plan and state machine, error and audit definitions). BAK call sites inside `crates/nv-stx-kernel/` module `kernel::protection` (checkpoint acceptance, reclaim floor, sync gate, restore authority, promotion driver) are tagged `SEAM-24`. Reference implementation: `providers/cp-005-backup/` (implements, owns no seam) |
| Consuming crates/services | `crates/nv-stx-kernel/`, `crates/nv-stx-object-io/` (`pre_ack` gate, `PublishRestore`, `PublishImport`), `crates/nv-stx-metadata/` (bytes of the `0xB0` BackupRecord family, staging domain `0x31`, snapshot leases, outbox, barrier), `crates/nv-stx-locks/` (epoch advance, protective hold, `ProtectionChangeEvent`), `crates/nv-stx-encoded-store/` (encoded record fetch and restore writes), `crates/nv-stx-extension-api/` and `crates/nv-stx-extension/` (provider hosting, `ConnectorEgressPolicy` broker enforcement of the destination, extension state families), `crates/nv-stx-net/` (SEAM-12 `EgressGrant`/`Destination` of the E-11 destination grant; used by the kernel and CP-005, not by `nv-stx-backup`), `crates/nv-stx-kms-client/` (`backup-wrap`), `crates/nv-stx-identity/` (manifest and acceptance signatures, restore-target admission), `crates/nv-stx-auth/` (backup and restore actions), `crates/nv-stx-admission/` (backup budgets, lag throttle), `crates/nv-stx-mgmt-api/` (routes, OpenAPI), `crates/nv-stx-telemetry/` (audit kinds, RPO metrics), `crates/nv-stx-transport/` (purpose `Backup`/`Export`), `crates/nv-stx-config/`, `crates/nv-stx-errors/`, `crates/nv-stx-types/`, `crates/nv-stx-testkit/`; `providers/cp-005-backup/`, `providers/cp-019-tikv-metadata/`, `providers/cp-014-xfs-store/`, `providers/cp-017-gc/`, `providers/cp-023-admin/`; `plugins/cp-007-validator/` and `plugins/cp-008-derived-output/` (state fixtures); `services/nv-stx-storage/`, `services/nv-stx-agent/`, `services/nv-stx-kms/`, `services/nv-stx-verifier/`, `services/nv-stx-lb/`, `services/nv-stx-console/`; `tools/nv-stxctl/`, `tools/nv-stx-plugin/`, `tools/pdk-mcp/`; `tests/scenarios/` |
| Machine-readable schemas | `bak.*` rows of `schemas/telemetry/audit-kinds.v1.toml` (range `0x0009xxxx`; the file is SEAM-18's, this seam supplies the rows and their `details`) |
| Planned schemas (created with the code that first needs them) | `schemas/rpc/bak/recovery.v1.proto` (`nv-stx.recovery.v1` provider RPC), `schemas/records/bak/backup-records.v1.proto` (`0xB0` record kinds), `schemas/formats/bak/container.v1.md` (common `NXBK` header, golden vectors), `schemas/formats/bak/manifest.v1.proto`, `schemas/formats/bak/segment.v1.md`, `schemas/formats/bak/snapshot-part.v1.md`, `schemas/formats/bak/inventory-part.v1.md`, `schemas/formats/bak/ledger-entry.v1.md`, `schemas/formats/bak/export-stream.v1.md`, `schemas/formats/bak/repository-layout.v1.toml`, `schemas/formats/bak/fixtures/` (golden repository), `schemas/config/bak/backup-policy.v1.json`, `schemas/openapi/bak-*.json` (merged by SEAM-17), `schemas/errors/bak.v1.toml` (domain `0x18`, merged by SEAM-20), All to be created |
| Architecture sources | MVP §1 (L24, L48), §3 (L80, L145, L152, L159-L174, L177, L268-L278), §4 (L333, L339, L345, L347, L349), §6 (L387, L403-L405, L411, L422, L434, L450, L460, L464-L466, L482, L492), §7 (L556, L572), §9 (L597, L599), §10 (L645, L649, L657, L667, L678-L680, L708, L736, L742, L746-L752), §14 (L995-L1013), §15 (L1027, L1029, L1077), §16 (L1091, L1093, L1119-L1121), §17 (L1199-L1208), §18 (L1266, L1295, L1300, L1319-L1325, L1331, L1339, L1342, L1346, L1366), §20 (L1436, L1445, L1452-L1456, L1475, L1498), §21 (L1554-L1585, incl. L1566, L1570-L1573), §22 (L1615, L1617), §23 (L1682, L1690, L1700); ADMIN §3 (L100-L101), §4 (L151), §9 (L269, L284-L286, L315, L317-L320), §10 (L374); CPD (L53, L55, L59, §3 L119-L123, L159, L218-L219, L242, §6 L249-L250, L265, L275); COV §2 (L53-L54, L64), §4 (L105, L117, L119), §9 (L226, L228); MKT (L86, L129, L209, L237, L430, §16 L718, §17 L752-L760); CONF §1.2 (L46, L50), §5 (L172), §5.6 (L251), §8 (L337), §12 (L427, L429), §14 C5 (L575-L577), §15.2 (L627-L629), §15.3 (L633-L637); PDE §5 (L119), §7 (L139-L153); PCFG L60; CHECK L54; FUTURE-FEATURES L120 |

## 1 Purpose and boundary

This seam is the contract for **making a namespace recoverable from an independent domain, proving what is recoverable, and putting a namespace back without weakening protection or reviving stale authority**. It owns:

1. **The CP-005 provider boundary** (`RecoveryProvider` / `CheckpointProposal`, contract family `nv-stx.recovery.v1`): what the provider may do (traversal, transfer, receipts, restore plans) against what the kernel owns (source pins, accepted checkpoint state, RPO behaviour, restore authority, recovery fencing) [ARCH] (MVP §14 L997; MVP §20 L1475, L1498).
2. **The per-namespace continuous protection stream** fed from the namespace-private mutation outbox, its segment format and the ordered barrier/checkpoint evidence across stream partitions, including the "no false checkpoint" rule [ARCH] (MVP §14 L1005-L1007; MVP §18 L1331).
3. **Backup leases and source pins** that block MVCC GC and record reclamation while an unfinished checkpoint needs them [ARCH] (MVP §6 L403-L405; MVP §14 L1007; MVP §10 L748).
4. **The backup destination protocol**: destination kinds, namespace-scoped destination grants, logical repositories, the repository object layout and destination receipts [ARCH] (MVP §14 L1001-L1003; CPD §3 L121-L123).
5. **The backup manifest schema**: format versions, namespace and security-domain context, trust class, schema IDs, plugin state, receipts and lineage, key envelopes, and the backup encryption profile including explicit `none` [ARCH] (MVP §4 L339; MVP §14 L999-L1001; MKT §16 L718; CONF §1.2 L46).
6. **RPO/RTO profiles**, lag exposure and the asynchronous versus synchronous remote-commit profile [ARCH] (MVP §14 L1009-L1011).
7. **Restore**: fenced staging domain, protective-hold reconciliation, the protection ledger, fencing-epoch advance before writes resume, and DR promotion [ARCH] (MVP §14 L1011-L1013; MVP §7 L572).
8. **Namespace export/import**, including the destination admission/import boundary for trust-class migration [ARCH] (MVP §4 L347; CONF §15.3 L633-L637).
9. **Backup API semantics** behind `N/backup-policies`, `N/backups`, `N/restores` [ARCH] (ADMIN §9.4 L317-L318; COV §2 L53-L54).

**Explicit non-goals.** [ARCH] Versioning, replicas and erasure coding are not backup (MVP §14 L1001); external tiering is not backup (FUTURE-FEATURES L120). [ARCH] A whole shared-database snapshot is infrastructure recovery material and never a tenant backup (MVP §6 L434). [ARCH] The framework does not archive obsolete plugins or guarantee that a replacement can read old data, configuration or checkpoints (MVP §14 L999). [ARCH] Simultaneous active writers in two clusters are not provided; the backup cluster is not a lock authority (MVP §7 L572). [ARCH] No automatic conversion, historical-provider compatibility or cutover manager for trust-class migration (MVP §4 L347). [ARCH] Cloudian cross-region replication parity is not a goal: nv-stx continuous backup is a separately qualified capability, because Cloudian 8.2 documents restrictions on locked source buckets and cross-region replication (MVP §7 L556). [PROPOSED] Record bytes, the outbox envelope, epoch values, KMS state-store backup and HTTP routes are owned by neighbours; this document states only the interface.

| Neighbour | What crosses the boundary |
|---|---|
| SEAM-02 DM | ID kinds (BAK range `0x0080-0x008F`), `RestoreId`, `NamespaceSecurityProfile`/`NamespaceProfileRef`/`TrustClass`, `SecurityDomainId`, generation newtypes (`ProfileVersion`, `PolicyGeneration`, `ProviderProfileGeneration`, `NamespaceEpoch`), `MvccLeaseId`, `ServiceInstanceRef`, encryption representation codes (family `0x02`), the scoped-token envelope (kind 4 restore handle), namespace lifecycle states (`Restoring`) |
| SEAM-03 MD | Record bytes of family `0xB0` and every backed-up family, staging domain `0x31`, `ProtectedTimestampLease` (`MvccLeaseId`) kind `BackupReader`/`Restore`/`Export`, `recovery_barrier`, outbox (record format, partitions, consumer acknowledgement), export/import of logical records |
| SEAM-04 PF | Stored record bytes copied verbatim (representation tag, transform descriptor, envelopes); restore writes through `EncodedStore` |
| SEAM-05 IO | `pre_ack` gate position, `PublishRestore`/`PublishImport`, backup pin row in the pin table, reclamation guard call site |
| SEAM-06 LK | `NamespaceEpoch` advance, `namespace-fence.v1`, protective hold and `protection_state`, `ProtectionChangeEvent`, lock recovery-blocking, `OldAuthorityFenceEvidence` |
| SEAM-09 TR | Encoded fetch buffers; traffic class "external backup/export", purpose `Backup`/`Export` |
| SEAM-12 NET | Owner of the `EgressGrant` record and `Destination` type (§3.5 there) that a backup destination grant is; egress registry row E-11 (backup destination over HTTPS/S3); endpoint cutover after DR |
| SEAM-13 ID | CP-005 product-service identity, storage service identity (acceptance signatures), restore-target admission, replacement-card rules |
| SEAM-14 AUZ | Backup/restore actions (`mgmt:` `ActionId`s) and roles, credential non-reactivation (its `DestinationGrant` never authorizes egress and is not a backup destination grant) |
| SEAM-15 KEY | `backup-wrap` purpose, `BackupWorker` role, key-retention for backups |
| SEAM-16 EXT | Contract-family hosting (`process` mode), `nvpv/1` `REQUEST`/`RESPONSE` for the host methods, the `ConnectorEgressPolicy` paired with the E-11 grant and the MD `0x0E` Destination record (§3.8, §3.24 there), extension-state families, restore of bindings as `Suspended(restored)` |
| SEAM-17 MGT | Route names, operations, `nv-stxctl backup`, `/v1/recovery/control-state` shape |
| SEAM-18 TEL | `bak.*` audit kinds, `nvstx_backup_rpo_lag_seconds`, transfer accounting |
| SEAM-20 ERR | `BAK_*` codes, kinds, retry classes |
| SEAM-21 ADM | Backup bandwidth/CPU budgets, lag throttle (`ThrottleSignal::BackupLag`, surfaced as `ADM_THROTTLED`), quota reservation for restore staging |
| SEAM-22 KMS | KMS state-store backup and independent key recovery (not BAK); backup key-dependency facts for destruction guard 3; namespace section import (R4) and key-domain `Restoring` for restore |
| SEAM-23 CON | Nothing for backup state: backup policy is cluster-authority state that a console client changes only through the cluster API (SEAM-23 §3.15.2, OD-CON-10); the console never marks DR fencing |
| SEAM-25 BIL | `MeteringBoundary::Restored` appended by the final promotion transaction when metering is enabled (§3.15.1) |

## 2 Parties and responsibilities

| Party | Role in this seam | Must | Must not |
|---|---|---|---|
| `nv-stx-storage` kernel (`crates/nv-stx-kernel/` `kernel::protection`, with CP-019 and CP-014 in-process) | Authoritative enforcement: issues checkpoint tickets and barriers, holds source pins, accepts or rejects checkpoints, computes RPO lag, applies lag policy, gates synchronous acknowledgements, authorizes restore staging and drives promotion | [ARCH] Own source pins, accepted protection/checkpoint state, required RPO behaviour, restoration authority and recovery fencing; accept evidence only for the current profile, exact namespace and valid committed history (MVP §14 L997); keep accepted recovery checkpoints and epochs among the kernel functions (MVP §20 L1436); never discard source data or log ranges an unfinished checkpoint needs (MVP §14 L1007) | [ARCH] Treat a successful notification or arbitrary worker receipt as proof of recoverability (MVP §14 L997); rewind a shared database or replace another namespace's records (MVP §14 L1011); let CP-005 failure advance a false checkpoint (MVP §18 L1331) |
| CP-005 provider process (`providers/cp-005-backup/`, unit `nv-stx-provider@cp-005`, hosted by nv-stx-storage's extension host on storage cards) | Backup scheduling, snapshot/change traversal, destination transfer and format adapters, restore planning and staging, export/import transfer | [ARCH] Construct evidence for the ordered barrier (MVP §14 L997); copy only that namespace's immutable chunks, manifests, ACLs, retention/hold state, metadata, explicit transform descriptors and required key envelopes (MVP §14 L1005); obtain durable destination receipts only after the declared durability boundary; preserve record identity and scope across reconnects (CPD §3 L123); expose lag on provider loss (CPD §3 L123) | [ARCH] Falsely advance a checkpoint or drop required source history (CPD §3 L123); deliver a shared infrastructure snapshot as a tenant backup (MVP §14 L1001); create cross-namespace deduplication references (MVP §14 L1001). [PROPOSED] Write repository objects for a namespace other than its ticket's |
| `nv-stx-agent` built-in management host | Serves backup routes; owns restore/export/import operations; idempotency; desired-state application; `/v1/recovery/control-state` | [ARCH] Preserve coherent metadata/object/retention history and source pins; expose RPO, source/destination watermark and incomplete protection; never let pause manufacture a completed checkpoint (ADMIN §9.4 L317); restore one namespace, reconcile retention uncertainty and fence old writers before promotion (ADMIN §9.4 L318); return `202` with an operation ID for long work (ADMIN §3 L101); receive signed, versioned desired state that covers backup and treat re-application of earlier settings as a new change that cannot weaken retention or revive fenced ownership (MVP §15 L1027). [PROPOSED] The backup part of that state arrives through the cluster authority, never the console registry (SEAM-23 §3.15.2, OD-CON-10) | [ARCH] Let cancellation invent successful durability or release retained protection (ADMIN §4 L151); let a raw shared-database snapshot become a tenant export (ADMIN §9.4 L318); let recovery bypass retention or fencing (ADMIN §9.4 L320) |
| `nv-stx-agent` node agent | Enrollment of replacement cards that become restore targets; recovery of desired configuration | [ARCH] Fence the failed identity, enroll the replacement, validate fresh evidence and issue key leases only after role admission (MVP §17 L1201-L1202) | [ARCH] Require the old card's private key to restore data keys (MVP §17 L1202); approve its own attestation (MVP §3 L170) |
| `nv-stx-kms` (only when selected features need keys) | Key authority for `backup-wrap` and for the source record key versions a backup depends on | [ARCH] Preserve recoverable key versions for retained backups (MVP §10 L645, L680); apply the KMS contract to backup key hierarchies (MVP §10 L708); recover an unchanged profile's namespace authority and key versions without the failed card (MVP §10 L742) | [ARCH] Be called for a backup whose sources and backup profile are all `none` (MVP §18 L1342). [PROPOSED] Release `backup-wrap` to any role except `BackupWorker` (SEAM-15) |
| `nv-stx-verifier` | Admits the restore target identity | [ARCH] Associate approved service identities with devices and namespace/role policy (MVP §3 L169) and sign scoped admission results (MVP §3 L145); replacement cards need fresh admission (MVP §17 L1202) | [ARCH] Approve its own requester (MVP §3 L169). [PROPOSED] Admit a restore target for a namespace whose role assignment was not approved by a security administrator |
| `nv-stx-lb` | Ingress on the data path whose acknowledgement may wait on the sync gate | [ARCH] Reject writes under old epochs (MVP §12 L973). [PROPOSED] Apply the SEAM-21 `ThrottleSignal` with `source = BackupLag` to the namespace write share and render `ADM_THROTTLED` as S3 `503 SlowDown` (SEAM-21 §3.19); invalidate namespace placement caches on `NamespaceEpoch` advance | [PROPOSED] Hold backup state, repository credentials or restore handles |
| `nv-stx-console` | No backup role | [PROPOSED] Nothing beyond transporting the cluster-API calls an operator's console client makes with a cluster-authority session; backup policy is cluster-authority state, never console desired state (SEAM-23 §3.15.2, OD-CON-10) | [PROPOSED] Store manifests, repository credentials, key envelopes or backup policy; mark an old authority fenced (that is an operator action on the old cluster, §3.15.3) |
| Extension host and plugin workers (`crates/nv-stx-extension/`) | Their bindings, processing state, receipts, lineage, jobs and private state are backup contents | [ARCH] Backups include private bindings, package/provider references, checkpoints, processing receipts, source lineage and stored schema identifiers; restore preserves owner-disabled state and applies current revocation/security floors (MVP §14 L999; MKT §16 L718) | [ARCH] Replace unavailable or revoked processing with unverified code (MVP §14 L999); disable required backup through a bucket toggle (MVP §1 L24; CPD L53) |
| `nv-stxctl` | `backup` command group | [ARCH] Use the same management API (MVP §3 L173; MVP §15 L1077) | [PROPOSED] Offer a backup or restore path that is not a documented API operation |
| `nv-stx-plugin` and PDK MCP adapter | Drive CP-005 development scenarios and backup fault injection on the development card | [ARCH] Use the kit for backup packages at their M1/M2 gates (PDE §7 L148); interrupt backups as a failure injection (MVP §18 L1266) | [ARCH] Suspend authority or retention checks to make a run pass (PDE §5 L119) |
| TiKV/PD (via CP-019 only) | Snapshot reads at a protected timestamp, MVCC retention, partition heads; whole-deployment transactional backup/restore | [ARCH] Ordering derives from committed timestamp/changefeed semantics or a verified partition sequence (MVP §14 L1007); the supported transactional backup/restore path is qualified as part of the backup gate (MVP §14 L1007) | [ARCH] Be rewound to restore one namespace (MVP §14 L1011); supply a tenant backup from a whole snapshot (MVP §6 L434) |
| Backup destinations: another nv-stx cluster (reference) or a qualified third-party S3 | Hold namespace repositories under immutable retention | [ARCH] Be a separate failure and administrative domain, ideally another nv-stx cluster with immutable retention and matching namespace isolation (MVP §14 L1001); third-party S3 only after scoped access, representation/encryption mode, retention and recovery behaviour are qualified (MVP §14 L1003) | [ARCH] Hold foreign records in a namespace's repository or cross-namespace content references (MVP §14 L1003); act as a second lock authority (MVP §7 L572). Dedicated media per namespace is neither required nor offered (MVP §14 L1003) |
| External HSM/KMS (behind nv-stx-kms) | Custody of roots that backed-up envelopes depend on | [ARCH] Use the provider's supported protected HA/backup process (MVP §10 L680) | [ARCH] Export keys into a Raft log or ordinary application export (MVP §10 L680, L736) |
| HAProxy | No backup role | [PROPOSED] Receive endpoint membership changes after DR promotion through SEAM-12 only | [ARCH] Hold object or location state (MVP §3 L161) |

## 3 Contract

### 3.1 Vocabulary

| Term | Meaning | Tag |
|---|---|---|
| Backup policy | Namespace-owned configuration naming a destination grant, repository, mode, RPO profile, retention and encryption profile | [ARCH] `N/backup-policies` (ADMIN §9.4 L317); fields [PROPOSED] |
| Repository | A namespace-owned logical repository at a destination, addressed by `RepositoryId`; never shared by two namespaces | [ARCH] logical backup repository per namespace (MVP §6 L411; MVP §14 L1001) |
| Protection stream | The ordered per-partition copy of the namespace outbox in repository segments | [ARCH] private continuous protection stream (MVP §14 L1001, L1005) |
| Barrier | `(barrier_ts, vector[partition → last commit_order])` read from all partition heads at one protected snapshot timestamp | [ARCH] verified barrier across stream partitions (MVP §14 L1007); mechanism from SEAM-03 §3.12 |
| Checkpoint | A barrier plus everything needed to reconstruct the namespace state at `barrier_ts` with the required protection | [ARCH] (MVP §14 L1005) |
| Accepted checkpoint | A checkpoint the kernel has accepted after validating the proposal; the only kind that is a recovery point | [ARCH] (MVP §14 L997; MVP §20 L1436) |
| Seal | Repository object, signed by the storage service identity, recording a kernel acceptance | [PROPOSED] |
| Source pin | Any obligation that keeps source data or log ranges alive for an unfinished checkpoint (snapshot lease, outbox consumer frontier, record reclaim floor) | [ARCH] (MVP §14 L1007; MVP §20 L1436) |
| Destination receipt | A provider-produced, kernel-checked record that one repository object reached the destination's declared durability boundary | [ARCH] (CPD §3 L121-L123); shape [PROPOSED] |
| Protection ledger | An independent namespace-private log of protection changes persisted synchronously before acknowledgement | [ARCH] (MVP §14 L1013) |
| Staging domain | MD domain `0x31` keyed by `restore_id` plus staged records; invisible to customer operations | [ARCH] fenced namespace staging domain (MVP §14 L1011); encoding SEAM-03 |
| Promotion | Kernel transition that publishes one verified staged checkpoint as the namespace state and advances the epoch | [ARCH] (MVP §14 L1011-L1013; ADMIN §9.4 L318) |
| DR promotion | Promotion on another cluster that becomes the namespace authority, after fencing the old authority | [ARCH] (MVP §7 L572) |
| Export package | A logical, operator-selected copy of namespace content for import into a different, newly created namespace | [ARCH] (MVP §4 L347; CONF §15.3 L635) |

### 3.2 Crate layout and code tagging

```
crates/nv-stx-backup/                [package.metadata.nv-stx] seams-owned = ["SEAM-24"]
  Cargo.toml                         seams-consumed = ["SEAM-02","SEAM-03","SEAM-04","SEAM-06","SEAM-13",
                                                       "SEAM-15","SEAM-16","SEAM-18","SEAM-20","SEAM-21"]
  src/lib.rs                         pub const SEAM_VERSION: &str = "0.1";
  src/ids.rs                         BAK ID kinds (§3.3)
  src/policy.rs                      BackupPolicy, RpoProfile, LagPolicy, RetentionProfile (§3.5)
  src/destination.rs                 DestinationProfile, DestinationKind, receipts (§3.9)
  src/repository.rs                  object keys, NXBK container codec (§3.10)
  src/stream.rs                      segment, snapshot-part, inventory-part codecs (§3.10)
  src/barrier.rs                     BarrierVector, CheckpointTicket (§3.7)
  src/proposal.rs                    CheckpointProposal and pure acceptance rules (§3.8)
  src/manifest.rs                    BackupManifest v1 (§3.11)
  src/ledger.rs                      ProtectionLedgerEntry, SyncSegment (§3.13)
  src/restore.rs                     RestorePlan, RestoreRecord state machine, promotion steps (§3.14-§3.15)
  src/continuity.rs                  ContinuityReport and checks BC1-BC6 after rebuild/replacement (§3.21)
  src/export.rs                      export stream and ImportAdmission (§3.16)
  src/provider.rs                    RecoveryProvider trait and nv-stx.recovery.v1 message types (§3.6)
  src/api.rs                         management resource bodies shared with nv-stx-mgmt-api (§3.18)
  src/audit.rs                       bak.* audit detail payloads (envelope SEAM-18) (§3.19)
  src/error.rs                       BakError -> nv-stx-errors (§6.1)
crates/nv-stx-kernel/src/protection/recovery.rs     SEAM-24-tagged enforcement (§3.8, §3.12-§3.15)
providers/cp-005-backup/                             implements nv-stx.recovery.v1; seams-consumed = ["SEAM-24", ...]
```

[PROPOSED] `nv-stx-backup` depends only on L0/L1 crates plus three L2 same-layer edges `nv-stx-backup → nv-stx-metadata` (record codecs for the `0xB0` family), `→ nv-stx-locks` (protection event types) and `→ nv-stx-extension-api` (provider descriptor); these edges are listed in SEAM-01 §3.3 and `layers.toml` (`[same-layer] L2`). [PROPOSED] It has no edge to `nv-stx-net` (L2) or to `nv-stx-extension` (L4): BAK types reference the E-11 destination grant only by `EgressGrantId` (a SEAM-02 kind) and the paired `ConnectorEgressPolicy` only by its MD `0x0E` Destination key (§3.9). [ARCH] The recovery format is preserved across Arm64 and x86_64 (CONF §7 L316). [PROPOSED] To meet that, every BAK codec uses explicit big-endian integers so repository bytes are identical on aarch64 and x86_64 (SEAM-01 §3.15 portable codecs). Every enforcement point carries a tag such as `// SEAM-24 INV-BAK-03: reject proposal whose receipts leave a gap`.

### 3.3 Identities

ID kinds registered in the BAK/BIL range `0x0080-0x009F` that SEAM-02 §3.2 allocates [PROPOSED; BAK takes `0x0080-0x008F`, BIL keeps `0x0090-0x009F`, OD-BAK-14]. All are SEAM-02 `Id128` random values with text form `<prefix>_<26 base32>`.

| Code | Prefix | Rust type | Entity | Issued by |
|---|---|---|---|---|
| 0x0080 | `bp` | `BackupPolicyId` | One backup policy of one namespace | Management host (CP-005 handler) |
| 0x0081 | `br` | `RepositoryId` | One logical repository at one destination | Kernel at policy activation |
| 0x0082 | `ck` | `CheckpointId` | One checkpoint (attempted, accepted or rejected) | Kernel at ticket issue |
| 0x0083 | `rd` | `RestoreId` | One restore (also keys staging domain class `0x31`, SEAM-03) | Kernel at restore creation |
| 0x0084 | `xp` | `ExportId` | One export package | Kernel at export creation |
| 0x0085 | `im` | `ImportId` | One import into a destination namespace | Kernel at import admission |
| 0x0086 | `bt` | `BackupAttemptId` | One checkpoint-building attempt (ticket) | Kernel |
| 0x0087 | `fe` | `FenceEvidenceId` | One DR old-authority fence evidence record | Management host |
| 0x0088-0x008F | - | reserved for BAK | - | - |

[PROPOSED] Prefixes are unique across the whole SEAM-02 registry (SEAM-02 §3.2 `PREFIX` rule). `RestoreId` uses `rd` and `BackupAttemptId` uses `bt` because SEAM-25 already assigns `rt` (`RatePlanId`, 0x0092) and `ba` (`BillingAccountId`, 0x0090).

Sequence numbers [PROPOSED]: `checkpoint_seq: u64` starts at 1 per repository and is gap-free over accepted checkpoints; `ledger_seq: u64` starts at 1 per policy ledger (each policy with `sync_scope ≥ ProtectionOnly` keeps its own copy of the namespace-private ledger in its repository) and is gap-free; `restore_handle` is a SEAM-02 scoped token of `token_kind = 4` whose payload is `restore_id ‖ plan_digest[32] ‖ stage_generation:u64`.

Records in MD family `0xB0` BackupRecord (namespace domain; SEAM-03 owns the bytes, BAK the meaning) [ARCH] namespace backup records (MVP §14 L1003); kinds [PROPOSED]:

| Kind | Record | `id` | Mutable | Purpose |
|---|---|---|---|---|
| `0x01` | `BackupPolicy` | `policy_id` | yes (revision CAS) | §3.5.1 |
| `0x02` | `RepositoryDescriptor` | `repository_id` | no | Binds repository to namespace, destination profile, trust anchor of the writer, `NXBK` major |
| `0x03` | `BackupState` | `policy_id` | yes | Progress and pins (below) |
| `0x04` | `Checkpoint` | `checkpoint_id` | state only | `{seq, kind, base_seq, barrier, manifest_digest, state: Open \| Accepted \| Rejected{code} \| Abandoned, bytes, accepted_commit_ts}` |
| `0x05` | `CheckpointBySeq` | `repository_id` + `seq:u64` sub-tuple | no | Ordered listing; needs the sub-tuple extension of OD-BAK-07 |
| `0x06` | `RestoreRecord` | `restore_id` | yes | §3.14.2 |
| `0x07` | `ExportRecord` | `export_id` | yes | §3.16 |
| `0x08` | `ImportRecord` | `import_id` | yes | §3.16 |
| `0x09` | `ProtectionLedgerState` | `policy_id` | yes | `{next_seq, last_entry_digest, last_receipt_seq}` |
| `0x0A` | `FenceEvidence` | `fence_evidence_id` | no | §3.15.3 |
| `0x0B` | `BackupKeyDependency` | `key_id` (SEAM-15 `KeyId`) plus a `sub:u64 = key_version` suffix (the OD-BAK-07 sub-tuple extension, which SEAM-03 §3.4.4 allows for kinds `0x05` and `0x0B`) | yes | §3.12.1: which retained checkpoints need one key version; read by the kernel's `KeyRetentionClearance` scan (SEAM-06 §3.18) |

`BackupState` (`0xB0`/`0x03`) [PROPOSED]:

| Field | Type | Rule |
|---|---|---|
| `accepted` | `Option<{seq: u64, checkpoint_id, barrier: BarrierVector, manifest_digest: [u8;32], accepted_commit_ts: u64}>` | Changed only by A-commit (§3.8) |
| `open` | `Option<CheckpointTicket>` | At most one open ticket per policy |
| `builder_fence` | u64 | +1 whenever a new CP-005 instance takes the builder lease |
| `builder_lease_expires_tso_ms` | u64 | TTL 30 s, renew every 10 s |
| `activated_ts` | u64 | Floor before the first ticket (§3.12) |
| `last_full_seq`, `incrementals_since_full` | u64, u32 | Drive `full_every` |
| `last_error` | `Option<{code: ErrorCode, at_tso_ms: u64}>` | Reported in status |
| `revision` | u64 | CAS |

### 3.4 Architecture of the seam

```mermaid
flowchart LR
  subgraph SRC["Source cluster (namespace authority)"]
    LB["nv-stx-lb"] -->|"S3 PUT/DELETE/retention"| ST["nv-stx-storage kernel<br/>kernel::protection"]
    ST <-->|"txn, snapshot lease, outbox, barrier"| MD["CP-019 / TiKV-PD"]
    ST <-->|"encoded fetch"| PF["CP-014 XFS"]
    ST <-->|"nv-stx.recovery.v1 (local IPC)"| C5["CP-005 provider process"]
    AG["nv-stx-agent<br/>management host"] -->|"N/backup-policies, N/backups, N/restores"| C5
    ST -->|"backup-wrap lease (when selected)"| KMS["nv-stx-kms"]
  end
  C5 -->|"HTTPS/S3 via egress grant E-11"| DST["Destination: nv-stx cluster or qualified S3<br/>namespace repository, Object Lock"]
  subgraph TGT["Restore target (same or replacement cluster)"]
    VF["nv-stx-verifier"] -->|"admission of target identities"| ST2["nv-stx-storage kernel"]
    C52["CP-005"] -->|"stage into 0x31"| ST2
  end
  DST -->|"restore read"| C52
```

[ARCH] The backup path leaves from the BlueField storage nodes to the independent backup destinations (MVP §3 L152, edge from storage node A to "Telemetry and independent backup destinations"); the independent backup target is a permitted integration endpoint (MVP §3 L80) and not a hidden host CPU dependency (MVP §3 L177; CPD L59). [PROPOSED] The transfer protocol to the reference destination (S3 over HTTPS to the destination cluster's namespace endpoint, through egress row E-11) is this seam's proposal for the transfer, authentication, retention and repository profile that CPD §3 L121 requires to be pinned in M0. [PROPOSED] CP-005 never holds TiKV credentials and never decodes records; it receives namespace-scoped capabilities from the kernel per ticket.

### 3.5 Backup policy and RPO profiles

#### 3.5.1 Policy record

`BackupPolicy` (MD `0xB0` kind `0x01`; semantics BAK) [PROPOSED fields; resource ARCH (ADMIN §9.4 L317)]. [ARCH] Namespace-owned backup policy is product configuration that uses the PCFG schema engine: its canonical resource exposes descriptor/preview links and its documented mutation path, with no second configuration database (PCFG L60). [PROPOSED] The descriptor is `schemas/config/bak/backup-policy.v1.json`.

| Field | Type / unit | Default | Rule |
|---|---|---|---|
| `policy_id` | `BackupPolicyId` | - | Immutable |
| `generation` | u64 | 1 | +1 on every change; proposals carry it |
| `required` | bool | from the namespace product profile | [ARCH] required backup is a product-service obligation, not bucket-owner disableable (MVP §1 L24; MVP §14 L999; CPD L53) |
| `mode` | `Scheduled{interval_s: u32}` \| `Continuous{checkpoint_interval_ms: u32}` | `Scheduled{3600}` (M1); `Continuous{2000}` (M2) | Interval bounds: scheduled 300 s - 7 d; continuous 500 ms - 60 s |
| `sync_scope` | `None` \| `ProtectionOnly` \| `All` | `None` | `All` = synchronous remote-commit profile; `ProtectionOnly` = synchronous protection ledger (§3.13) |
| `destination` | `{grant: EgressGrantId, dest_id: Id128, profile: DestinationProfileRef}` | - | `grant`: a SEAM-12 §3.5 `EgressGrant` (`EgressGrantId`, EXT 0x0049 `xg`) for egress row E-11; `dest_id`: the MD `0x0E` Destination record (SEAM-16 §3.8; key `dest_id:id128`, SEAM-03 §3.4.4) that pairs that grant with its SEAM-16 §3.24 `ConnectorEgressPolicy`; field values §3.9.2 |
| `repository_id` | `RepositoryId` | allocated at activation | One repository per policy |
| `full_every` | `{max_incrementals: u32, max_age_s: u32}` | `{10_000, 604_800}` | Bounds restore replay length |
| `retention` | `{min_retain_days: u16, lock_mode: Compliance \| Governance, thinning: Vec<ThinningRule>}` | `{7, Compliance, [all:24h, hourly:7d, daily:35d]}` | Destination Object Lock retention; thinning only removes PITR points, never data still referenced by a retained checkpoint |
| `lag_policy` | `{alert_after_s: u32, action: Alert \| Throttle{throttle_after_s: u32}}` | `{alert_after_s: 30, action: Alert}` | [ARCH] alert or throttle according to policy (MVP §14 L1009) |
| `backup_encryption` | `None` \| `Encrypted{provider, suite: u16, key_policy_ref}` | `None` (explicit) | [ARCH] `none` is selectable and does not decrypt an encrypted source (MVP §14 L1001) |
| `budget` | `{weight: u16, max_bytes_per_s: u64}` | `{100, 0 = admission default}` | [ARCH] weighted fairness for backup (MVP §6 L460); enforcement SEAM-21 |
| `verify_every_s` | u32 | 86,400 | Scheduled repository verification job (§3.18.2) |
| `state` | `Active` \| `Paused{since_ns, by, reason}` \| `Retiring` | `Active` | Pause stops construction, keeps pins (§3.12) |

#### 3.5.2 RPO/RTO profiles

| Profile | Acknowledgement path | Recovery point | Target | Tag |
|---|---|---|---|---|
| `scheduled` | Unchanged | Latest accepted checkpoint; RPO ≤ interval + build time, disclosed | Initial backup/restore at M1 | [ARCH] initial backup/restore M1 (MVP §21 L1571; COV §2 L53); profile [PROPOSED] |
| `async-continuous` | Unchanged | Latest accepted checkpoint | Measured RPO ≤ 5 s under the qualified workload | [ARCH] (MVP §14 L1009); qualification M2 (MVP §21 L1572) |
| `sync-remote-commit` (`sync_scope = All`) | S3 acknowledgement waits for the destination receipt of the mutation's sync segment (§3.13) | Every acknowledged write | Zero loss of acknowledged writes, WAN latency and destination availability in the write path | [ARCH] optional profile (MVP §14 L1009) |
| `sync-protection-ledger` (`sync_scope = ProtectionOnly`) | Protection changes wait for the ledger receipt | Every acknowledged protection change; data RPO per the async profile | Protection-state RPO 0 | [ARCH] (MVP §14 L1013) |
| RTO | - | Recorded from full restore exercises at representative capacity | Measured, not promised | [ARCH] (MVP §14 L1011); targets agreed after M0 (MVP §23 L1682) |

[ARCH] Without a synchronous protection ledger, the profile discloses its protection-state RPO and uncertain recovery stays fail-closed (MVP §14 L1013). [PROPOSED] The management API reports `protection_rpo = "checkpoint-lag"` for `sync_scope = None`.

[ARCH] Every profile in this table, including `async-continuous`, is a separately qualified nv-stx capability; none is claimed as Cloudian cross-region replication parity, and backup of Object Lock source buckets is qualified on its own terms (MVP §7 L556). [ARCH] Continuous backup/PITR is an M2 deliverable (MVP §21 L1572) and M2 qualifies the production RPO and restore requirements under load (CPD §3 L123).

#### 3.5.3 Lag definition and exposure

[ARCH] Expose actual recovery lag and alert or throttle according to policy when the destination falls behind (MVP §14 L1009); backup RPO is a required metric (MVP §16 L1093).

[PROPOSED] Definitions, all in milliseconds of the PD TSO physical part (the lease clock SEAM-03 OD-MD-16 recommends; how the physical part is extracted from a TSO value is qualified in M0 against the pinned PD release), so they are differences of one clock and need no qualified wall time (the fsp01 card clock is unsynchronized, brief §6):

| Quantity | Definition |
|---|---|
| `source_watermark_ts` | Commit timestamp of the newest committed outbox event of the namespace (any partition), sampled by the kernel |
| `destination_watermark_ts` | `barrier_ts` of the latest accepted checkpoint (or the sync frontier when `sync_scope = All`) |
| `rpo_lag_ms` | `0` if `source_watermark_ts <= destination_watermark_ts`, else `tso_now_ms - physical(destination_watermark_ts)` |
| `pending_events`, `pending_bytes` | Events and record bytes committed after the destination watermark |
| `pinned_bytes` | Bytes whose reclamation is blocked by this policy's reclaim floor (§3.12) |

Metric `nvstx_backup_rpo_lag_seconds{policy}` is registered by SEAM-18. When `action = Throttle` and `rpo_lag_ms > throttle_after_s * 1000`, the kernel raises a SEAM-21 `ThrottleSignal{source: BackupLag, scope: namespace, effect: ScaleWriteRate}`; SEAM-21 implements the throttle and clients receive `ADM_THROTTLED` (S3 `503 SlowDown`), never a `BAK_*` code (SEAM-21 §3.19) [PROPOSED]; `bak.lag.threshold_crossed` records the reason. Required backup protection is never dropped to free space [ARCH] (MVP §6 L405).

### 3.6 The CP-005 provider boundary (`nv-stx.recovery.v1`)

[ARCH] CP-005 implements backup scheduling, snapshot/change traversal, destination transfer/format adapters and restore planning as a required product-service plugin; the kernel owns source pins, accepted protection/checkpoint state, required RPO behaviour, restoration authority and recovery fencing (MVP §14 L997; MVP §20 L1475). [ARCH] `RecoveryProvider` / `CheckpointProposal`: snapshot/change traversal, backup receipts and restore plans; bind coherent history and protection state to a verified namespace checkpoint before advancing pins or reopening access (MVP §20 L1498). [ARCH] Product-service plugins carry an explicit service identity and administrator lifecycle (MVP §20 L1445; MKT L129). Hosting is `process` per SEAM-16 §3.19.3 [PROPOSED there].

```rust
// crates/nv-stx-backup/src/provider.rs   [PROPOSED]
/// Implemented by CP-005. Every method is bound to one namespace by the ticket or plan it receives;
/// the provider never selects a namespace itself.
pub trait RecoveryProvider: Send + Sync + 'static {
    fn descriptor(&self) -> &ProviderDescriptor;            // family "nv-stx.recovery.v1" (SEAM-16)

    // Backup. CP-005 schedules checkpoints itself (MVP §14 L997) and opens each one with
    // RecoveryHost::open_checkpoint. The kernel dispatches build_checkpoint only for an on-demand
    // `POST N/backups` and for the forced Full after a promotion (§3.15.1 step 9); CP-005 then opens the
    // ticket the same way, so the kernel alone issues barriers in both paths.
    async fn build_checkpoint(&self, host: &dyn RecoveryHost, req: CheckpointRequest)
        -> Result<CheckpointAcceptance, BakError>;          // req: {policy, policy_generation, force_full, operation_id}
    async fn write_sync_segment(&self, host: &dyn RecoveryHost, seg: SyncSegmentRequest)
        -> Result<DestinationReceipt, BakError>;            // sync_scope = All (§3.13)
    async fn append_ledger(&self, host: &dyn RecoveryHost, entry: ProtectionLedgerEntry)
        -> Result<DestinationReceipt, BakError>;            // sync_scope >= ProtectionOnly
    async fn write_seal(&self, host: &dyn RecoveryHost, acceptance: &CheckpointAcceptance)
        -> Result<DestinationReceipt, BakError>;
    async fn verify_repository(&self, host: &dyn RecoveryHost, req: VerifyRequest)
        -> Result<VerifyReport, BakError>;
    async fn collect_repository(&self, host: &dyn RecoveryHost, req: RepositoryGcRequest)
        -> Result<RepositoryGcReport, BakError>;            // destination-side thinning (§3.10.4)

    // Restore
    async fn plan_restore(&self, host: &dyn RecoveryHost, req: RestorePlanRequest)
        -> Result<RestorePlan, BakError>;
    async fn stage_restore(&self, host: &dyn RestoreHost, plan: ValidatedRestorePlan)
        -> Result<StagingReport, BakError>;

    // Export / import (§3.16)
    async fn export(&self, host: &dyn RecoveryHost, ticket: ExportTicket) -> Result<ExportReport, BakError>;
    async fn import(&self, host: &dyn ImportHost, ticket: ImportTicket) -> Result<ImportReport, BakError>;
}

/// Kernel-side capabilities granted per ticket (served by nv-stx-storage over nv-stx.recovery.v1).
pub trait RecoveryHost: Send + Sync {
    async fn open_checkpoint(&self, req: OpenCheckpointRequest)  // {policy, policy_generation, builder_fence}
        -> Result<CheckpointTicket, BakError>;              // OpenCheckpoint: kernel issues barrier and lease (§3.7)
    async fn renew(&self, ticket: &CheckpointTicket) -> Result<CheckpointTicket, BakError>;
    async fn read_events(&self, ticket: &CheckpointTicket, partition: u16, after_order: u64, limit: u32)
        -> Result<EventBatch, BakError>;                    // MD outbox, scope from ticket
    async fn read_snapshot(&self, ticket: &CheckpointTicket, cursor: SnapshotCursor, limit: u32)
        -> Result<SnapshotPage, BakError>;                  // full checkpoints
    async fn read_keys_at_barrier(&self, ticket: &CheckpointTicket, keys: &[TouchedKey])
        -> Result<Vec<KeyValueAtBarrier>, BakError>;        // incremental delta (§3.7.3)
    async fn fetch_records(&self, ticket: &CheckpointTicket, ids: &[RecordId], into: &mut dyn RecordSink)
        -> Result<FetchSummary, BakError>;                  // encoded bytes, purpose Backup (SEAM-09)
    async fn backup_key(&self, ticket: &CheckpointTicket) -> Result<Option<BackupKeyHandle>, BakError>;
    async fn propose(&self, proposal: CheckpointProposal) -> Result<CheckpointAcceptance, BakError>;
    async fn abandon(&self, ticket: CheckpointTicket, reason: AbandonReason) -> Result<(), BakError>;
    async fn begin_export(&self, ticket: &ExportTicket) -> Result<ExportLease, BakError>;   // BeginExport (§3.16)
    async fn export_read(&self, lease: &ExportLease, cursor: ExportCursor, limit: u32)
        -> Result<ExportPage, BakError>;                    // ExportRead: decoded logical objects, purpose Export
}

/// Restore-side capabilities, bound by the kernel to one restore_id and stage_generation (§3.14.3).
pub trait RestoreHost: Send + Sync {
    async fn begin_stage(&self, plan: &ValidatedRestorePlan) -> Result<StageLease, BakError>;      // BeginStage
    async fn stage_metadata(&self, lease: &StageLease, part: SnapshotPartBytes)
        -> Result<StagedCount, BakError>;                   // StageMetadata: into domain class 0x31 only
    async fn reserve_record(&self, lease: &StageLease, record: RecordId, stored_len: u64, sha256: [u8; 32])
        -> Result<RecordReservation, BakError>;             // ReserveRecord: keeps the source RecordId (OD-BAK-10 (b));
                                                            // Reused when identical bytes are live (Rollback);
                                                            // a live RecordId with other bytes => BAK_REPOSITORY_INTEGRITY
    async fn stage_record(&self, lease: &StageLease, reservation: &RecordReservation,
        body: &mut dyn RecordSource) -> Result<(), BakError>; // StageRecords: EncodedStore write of the verbatim bytes, checksum verified
    async fn restore_key(&self, lease: &StageLease, envelope: &BackupDekEnvelope)
        -> Result<RestoreKeyHandle, BakError>;              // RestoreKey: backup-wrap UNWRAP of an NXBK TLV 0x0001,
                                                            // scoped to restore_id; custody of the DEK follows OD-BAK-21
    async fn complete_stage(&self, lease: &StageLease, report: &StagingReport) -> Result<(), BakError>; // CompleteStage
}

/// Import-side capabilities of the destination namespace, bound to one import_id (§3.16).
pub trait ImportHost: Send + Sync {
    async fn begin_import(&self, ticket: &ImportTicket) -> Result<ImportLease, BakError>;       // BeginImport: checks I1-I8
    async fn publish_object(&self, lease: &ImportLease, header: LogicalObjectHeader,
        body: &mut dyn RecordSource) -> Result<ImportedVersion, BakError>; // ImportPublish: IO PublishImport gates
}
```

Wire mapping [PROPOSED]: message bodies are defined in `schemas/rpc/bak/recovery.v1.proto` and travel as family-specific bodies of SEAM-16 §3.19.5 `nvpv/1` (the provider-process protocol, `nvwk/1` frame layout, magic "NVPV") over the provider connection between `nv-stx-provider@cp-005` and `nv-stx-storage` on the same card. Kernel → CP-005 calls (`BuildCheckpoint` for on-demand and post-promotion checkpoints only, `SyncSegmentRequest`, `LedgerAppend`, `PlanRestore`, `StageRestore`, `Export`, `Import`) are `DISPATCH`/`DISPATCH_RESULT`. CP-005 → kernel calls (the `RecoveryHost`/`RestoreHost`/`ImportHost` methods) are `nvpv/1` `REQUEST` (`0x14`)/`RESPONSE` (`0x15`), accepted only for methods listed in the `nv-stx.recovery.v1` `host_methods[]` and only on the admitted CP-005 session (SEAM-16 §3.19.2, §3.19.5); that family entry also sets `session_secret = true` for §3.9.3. This is OD-BAK-20 option (a), which SEAM-16 adopted as the default of its OD-EXT-29; the two ODs are one decision. This document does not use SEAM-08 `nvrpc/1` for this boundary. Record bytes move in SEAM-09 typed buffers with purpose `Backup`. The kernel authenticates the peer by the `HELLO` exchange and admitted provider descriptor of SEAM-16 §3.19.1 and §3.19.5 plus `SO_PEERCRED` on the local socket.

| Message | Direction | Key fields | Owner rule |
|---|---|---|---|
| `OpenCheckpoint` → `CheckpointTicket` | CP-005 → kernel | `policy_id`, `policy_generation`, `builder_fence`; reply: `attempt`, `checkpoint_id`, `seq`, `kind`, `barrier`, `snapshot_lease`, `prev`, `base_seq`, `encryption`, `deadline` | Kernel issues the barrier; CP-005 cannot choose it (§3.7) |
| `ReadEvents`, `ReadSnapshot`, `ReadKeysAtBarrier`, `FetchRecords` | CP-005 → kernel | `attempt` | Scoped to the ticket's namespace and snapshot lease |
| `ProposeCheckpoint` → `CheckpointAcceptance` \| error | CP-005 → kernel | §3.8 | Kernel validates; acceptance is signed by the storage service identity |
| `AbandonCheckpoint` | CP-005 → kernel | `attempt`, reason | Releases lease; records `Abandoned` |
| `SyncSegmentRequest` → `DestinationReceipt` | kernel → CP-005 | partition, order range, values, record IDs | §3.13 |
| `LedgerAppend` → `DestinationReceipt` | kernel → CP-005 | `ProtectionLedgerEntry` | §3.13 |
| `BeginStage`, `StageMetadata`, `ReserveRecord`, `StageRecords`, `RestoreKey`, `CompleteStage` | CP-005 → kernel | `restore_id`, `stage_generation` | §3.14 |
| `BeginExport`, `ExportRead` (`RecoveryHost`), `BeginImport`, `ImportPublish` (`ImportHost`) | CP-005 → kernel | `export_id` / `import_id` | §3.16 |
| `BuildCheckpoint` → `CheckpointAcceptance` | kernel → CP-005 | `policy`, `policy_generation`, `force_full`, `operation_id` | On-demand `POST N/backups` and the post-promotion `Full` only; CP-005 still opens the ticket with `OpenCheckpoint` |

### 3.7 Protection stream, barriers and checkpoint tickets

#### 3.7.1 Stream source

| Rule | Tag |
|---|---|
| Namespace-scoped object/version mutations are published into the namespace's private transactional outbox; event delivery is at least once and consumers use stable scoped IDs and idempotent application | [ARCH] (MVP §14 L1005; MVP §6 L482) |
| Each active policy registers one **mandatory** outbox consumer `bak:<policy_id>`; its acknowledged frontier moves only after checkpoint acceptance (§3.8 step A-commit) | [PROPOSED] (SEAM-03 §3.6.6 `mandatory: bool`; §3.12 retention) |
| Recovery ordering derives from committed database timestamp/changefeed semantics or a verified serialized partition sequence, never request arrival order or precommit wall-clock time | [ARCH] (MVP §14 L1007) |
| Retention/hold changes are replayed in commit order; a restrictive update is not remotely protected until its checkpoint is durable; deletion markers and policy history are preserved | [ARCH] (MVP §14 L1005) |
| Every namespace-domain transaction that mutates a backed-up family (§3.7.4) emits at least one outbox event whose payload lists every touched backed-up key as `TouchedKey{family: u8, tuple_digest: [u8; 32], tuple: bytes ≤ 1,100}` | [PROPOSED]; interface requirement on SEAM-03 (OD-BAK-07) |

#### 3.7.2 Barrier

[ARCH] A namespace recovery point is a verified barrier across its stream partitions, accounting for transactions spanning partitions and unresolved earlier transactions; it is not the most recent event timestamp one worker observed (MVP §14 L1007). [PROPOSED] BAK uses SEAM-03's barrier unchanged: a snapshot read at protected timestamp `T` of all `P` partition heads yields `vector[p] = last commit_order ≤ T`; because events and heads are written in one transaction, the barrier contains exactly the events committed at or before `T`, including cross-partition transactions; the pinned client's lock-resolution behaviour for that read is qualified in M0 (SEAM-03 §3.12).

```rust
// crates/nv-stx-backup/src/barrier.rs   [PROPOSED]
pub struct BarrierVector {
    pub barrier_ts: u64,                 // PD TSO of the protected snapshot (SEAM-03 §3.14)
    pub partitions: u16,                 // P, fixed at namespace creation (SEAM-03)
    pub last_order: Vec<u64>,            // len == partitions; 0 = no event yet in that partition
}
impl BarrierVector {
    pub fn digest(&self) -> [u8; 32];    // SHA-256 over "NXBV" ‖ barrier_ts ‖ partitions ‖ last_order[] (BE)
    pub fn dominates(&self, prev: &BarrierVector) -> bool; // ts > prev.ts and every last_order >= prev
}

pub struct CheckpointTicket {
    pub attempt: BackupAttemptId,
    pub checkpoint_id: CheckpointId,
    pub tenant: TenantId, pub namespace: NamespaceId,
    pub policy: BackupPolicyId, pub policy_generation: u64, // BackupPolicy.generation (§3.5.1), not AUZ PolicyGeneration
    pub repository: RepositoryId,
    pub seq: u64,                        // accepted_seq + 1
    pub kind: CheckpointKind,            // Full | Incremental
    pub base_seq: u64,                   // seq of the full checkpoint this chain builds on (== seq for Full)
    pub barrier: BarrierVector,
    pub prev: Option<AcceptedRef>,       // { seq, barrier, manifest_digest }
    pub snapshot_lease: MvccLeaseId,     // SEAM-02 0x0021 `mv`: MD ProtectedTimestampLease kind BackupReader at barrier_ts
                                         // (never SEAM-15's KMS LeaseId 0x0061)
    pub builder_fence: u64,
    pub encryption: BackupEncryption,
    pub expires_at_tso_ms: u64,
}
```

#### 3.7.3 Full and incremental checkpoints

[ARCH] Combine namespace-scoped consistent logical metadata snapshots with ordered mutation replay and protected chunk inventories (MVP §14 L1007).

| Kind | Metadata content | Record content | Stream content |
|---|---|---|---|
| `Full` | Every backed-up record of the namespace read from the snapshot at `barrier_ts` (snapshot parts, mode `Full`) | Every record reachable at `barrier_ts` that is not yet in the repository | Segments `(prev.vector[p], vector[p]]` when a previous checkpoint exists |
| `Incremental` | For every `TouchedKey` in events `(prev.vector[p], vector[p]]`, its value at `barrier_ts` or a tombstone (snapshot parts, mode `Delta`) | Records newly reachable at `barrier_ts` and not yet in the repository | Segments `(prev.vector[p], vector[p]]` for every partition |

[PROPOSED] Reading touched keys at `barrier_ts` (not per event) makes the incremental state exactly the state at the barrier; the segments preserve the full ordered history (markers, retention and hold changes) for audit and for PITR replay inside a window when that is added later (OD-BAK-02). The first checkpoint of a repository is always `Full`; a new `Full` is forced by `full_every`, by a partition-count mismatch, after a restore promotion and after any `MD_FEED_GAP` (SEAM-03).

#### 3.7.4 What a checkpoint contains

Namespace-domain families (SEAM-03 §3.4.4) [PROPOSED selection; ARCH content list MVP §14 L999, L1005]:

| Families | In backup | Restore treatment |
|---|---|---|
| `0x01` NamespaceDescriptor | yes | State and the `namespace_epoch` mirror (written in the same transaction as `0x0F`, SEAM-03 §3.6.2) replaced at promotion (§3.15) |
| `0x02`-`0x06`, `0x0A` bucket catalog/record/tombstones, policy stripes and documents, bucket config | yes | Restored |
| `0x07` IdentityMapping (subject rows and SID lookup rows, `Retired` SID rows included so a restored namespace never reassigns a SID, SEAM-14 §3.14), `0x40` FolderSecurity, `0x41` SecurityDescriptor | yes | Restored, then ACL-verified (§3.14) |
| `0x42` NamespaceMembership, `0x43` NamespaceRoleBinding (`Namespace`-, `Bucket`- and `Prefix`-scope bindings; SEAM-14 §3.3) | yes | Restored verbatim; their owner fields and binding scopes are checked like every staged value (§3.14.3 verification; §3.15.1 step 2 (c)). They name principals, groups and roles, never credentials, so restoring them reactivates no credential, session or writer ownership, and promotion still issues the new access generation (§3.15.1 step 5) [ARCH] recover identity/configuration (MVP §14 L1011); never reactivate old credentials or writer ownership (MVP §6 L466). A restored membership or binding whose principal, group or custom role is absent at the target authorizes nothing, because administrative-domain records are not part of a namespace backup [PROPOSED] |
| `0x08` S3Credential | metadata only, never secret material (SEAM-03 0.21 R17 stores the sealed secret in this value: how a backup excludes it is SEAM-03 OD-MD-31, recommended (b) by the SEAM-03 owner's ruling; until it closes, no reader backs up or exports `0x08`) | Restored as revoked; new credentials required [ARCH] (MVP §6 L466). Under OD-MD-31 (b), promotion (§3.15.1 step 5) writes each restored `0x08` as `REVOKED` together with its `0x45` and deletes the namespace's secret rows [PROPOSED] |
| `0x45` S3CredentialById (SEAM-03 0.16: `credential_id` → `access_key_id`) | held until SEAM-03 OD-MD-31 closes; then yes, metadata only (the index holds no secret), always together with its `0x08` (SEAM-03 R18 refuses a `0x45` put without its `0x08` put) | Restored together with its `0x08` row, which restores as revoked, so the index reactivates nothing; restored verbatim, never re-pointed (SEAM-03 §3.4.4). A promotion batch (§3.15.1 step 2) carries every write-set coupling SEAM-03's commit enforces, or CP-019 refuses it with `MD_VALUE_MALFORMED`: each `0x45` with its `0x08` (R18, puts and deletes), each BucketNameCatalog `0x02` with its BucketRecord `0x03`, and each `0xC1`/`0xC2` with its bucket's `0x03` (SEAM-03 §3.6) [PROPOSED] |
| `0x09` ProviderProfile, `0x0C` LockPolicy | yes | Restored |
| `0x0D` SecretReference, `0x0E` Destination | metadata only | Secret values must be re-supplied [ARCH] write-only secrets (ADMIN §9.2 L284); a `0x0E` record keeps its `EgressGrantId` and `ConnectorEgressPolicy` (SEAM-16 §3.8) |
| `0x0F` NamespaceFence | yes; source of `namespace_epoch_at_barrier` (§3.11) and of the restored `lock_counter_floor` | Rewritten by LK during promotion: `fence_state` per §3.15.1, `lock_counter_floor` raised by 2^32, new `lock_token_key_generation` and `namespace_epoch` (SEAM-06 §3.17 steps 2, 5 and 6), `protection_state` per §3.15.4 [PROPOSED] |
| `0x10`-`0x15`, `0x17` heads, versions, writer locks, tags, rich metadata, derived artifacts | yes | Locks recovery-blocked (SEAM-06 §3.17) |
| `0x19` ObjectVersionOrder | yes | Restored with its `0x11` row (the source writes both in one publication transaction, SEAM-03 §3.4.4); never an authority [PROPOSED] |
| `0x20` ManifestPage, `0x22` RecordDirectory (identity, representation, key_ref; never placements) | yes | Records re-placed; RecordIds kept (OD-BAK-10 (b), §3.14.3) |
| `0x25` StripeDescriptor, `0x27` Allocation, `0x28` SegmentInventory | no | Physical placement state of the source; rebuilt when staging re-places the records through `EncodedStore` (§3.14.3) [PROPOSED] |
| `0x26` SupersedingEnvelope | yes | Restored with its record (same RecordId), so a DEK rewrapped after a rotation stays readable; its key versions are `KeyDependency` entries (§3.11) [ARCH] preserve the necessary key envelopes (MVP §7 L556); [PROPOSED] mechanism |
| `0x30`-`0x32` multipart uploads/parts | no | In-progress uploads are not restored (OD-BAK-09) |
| `0x50` IndexEntry | no | Rebuilt from `0x51` definitions |
| `0x51` IndexDefinition | yes | Rebuild job queued |
| `0x60`-`0x63` quota reservations, counters, grants, reconciliation | no | Usage reconciled by SEAM-21 after promotion; billed storage levels reset by `MeteringBoundary::Restored` (§3.15.1 step 8, SEAM-25 §3.8) |
| `0x70`-`0x72` outbox | no (carried as segments) | Outbox restarts at fresh heads |
| `0x80`-`0x85` bindings, processing state and receipts, jobs, schedules, binding state | yes | Bindings `Suspended(restored)`; jobs not resumed until current admission (SEAM-16 §3.27) |
| `0x44` DestinationGrant (SEAM-14 §3.16 `destination-grant.v1`; SEAM-16 §3.8) | yes | Restored verbatim with the binding named by its `source_binding`; while that binding is `Suspended(restored)` the grant authorizes no output, and it becomes usable only after the binding passes current admission and revocation floors (§3.15.1 step 7; SEAM-16 §3.27; INV-BAK-17), so a restored grant never revives cancelled output authority [ARCH] back up grants (CPD §6 L265; MKT §16 L712); restore must not revive cancelled output authority (CONF §14 L567); [PROPOSED] mechanism |
| `0x90`-`0x93` AuditBatch, AuditStreamHead, AuditForwardCursor, AuditExportCursor | no (OD-BAK-23) | Audit stream heads and cursors start fresh at promotion; the independent audit copy is SEAM-18 §3.8 R2, written by CP-006 [PROPOSED] |
| `0x0B` Idempotency, `0x16` PublicationMarker, `0x23` RecordPin, `0x24` StagingLease, `0xA0` RoutingHint | no | Transient or rebuildable |
| `0x1A` ReadLease (#1140; SEAM-03 R20) | no (excluded: ephemeral) | Ephemeral holder state: not backed up, not restored, and promotion never recreates leases [PROPOSED] (owner nv-stx5 approved, 7 November 2026) |
| `0x18` WriterLockStateIndex | no | Rewritten by LK in the promotion transactions that move each restored `0x12` WriterLock to `recovery_blocked` (SEAM-03 writes it in the same transaction as every lock state change) [PROPOSED] |
| `0x21` FingerprintIndex (optional, CP-009) | no | Not restored: it is an optional candidate index, never an authority (SEAM-03 OD-MD-20), and restoring it would need the namespace fingerprint key lineage at the target; new writes start without reuse candidates and CP-009 may rebuild entries for restored records only through its own admitted job [PROPOSED] |
| `0xB0` BackupRecord | kinds `0x01` policies, `0x02` repositories and `0x0B` key dependencies only | Policy resumes with a new `Full` after promotion; kind `0x0B` entries never shrink through a restore (§3.12.1) |
| `0xC0` NamespaceSecurityProfile, `0xC1` BucketEncryptionProfile, `0xC2` BucketTransformConfig | yes | Restored verbatim: profile identity is immutable and every bucket keeps exactly one `0xC1`, `none` included (SEAM-03 §3.4.4); V3 compares the restored `0xC0` with the target [ARCH] trust class and profile in backup manifests (CONF §1.2 L46); bucket encryption profile chosen at bucket creation (MVP §10 L653) |

[PROPOSED] Every namespace-domain family of SEAM-03 §3.4.4 appears in this table (CT-BAK-46 diffs it against `schemas/records/md/key-layout.v1.toml`). A family added to SEAM-03 later is excluded from backup until this table names it, and a restore of a manifest that lists an unknown family fails V4 (`BAK_SCHEMA_UNSUPPORTED`). Note on numbering: `0x31` names two different things in SEAM-03; in this document "staging domain `0x31`" always means the domain class `NamespaceStaging = 0x31` (SEAM-03 §3.3), and "family `0x31`" means MultipartPart inside the namespace domain class `0x30`.

Record bytes: [ARCH] immutable chunks, manifests, explicit transform descriptors and required key envelopes (MVP §14 L1005). [PROPOSED] CP-005 copies the stored record bytes exactly as CP-014 returns them from encoded fetch (SEAM-04 framing, representation tag, transform descriptor, envelope), so an encrypted source stays ciphertext and a `none` source stays plaintext; CP-005 never decodes [ARCH basis] (MVP §14 L1001).

### 3.8 Checkpoint acceptance and the "no false checkpoint" rule

[ARCH] The provider constructs evidence for the ordered barrier; core guards accept it only for the current profile, exact namespace and valid committed history; neither a successful notification nor an arbitrary worker receipt is proof of recoverability (MVP §14 L997). [ARCH] Advance a durable checkpoint only when the destination can reconstruct that checkpoint with the required protection (MVP §14 L1005). [ARCH] CP-005 failure cannot advance a false backup checkpoint (MVP §18 L1331). [ARCH] Pause never manufactures a completed checkpoint (ADMIN §9.4 L317).

```rust
// crates/nv-stx-backup/src/proposal.rs   [PROPOSED]
pub struct CheckpointProposal {
    pub attempt: BackupAttemptId, pub checkpoint_id: CheckpointId,
    pub namespace: NamespaceId, pub policy: BackupPolicyId, pub policy_generation: u64,
    pub repository: RepositoryId, pub builder_fence: u64, pub provider_release: ArtifactDigest,
    pub seq: u64, pub kind: CheckpointKind, pub base_seq: u64,
    pub barrier_digest: [u8; 32],                       // must equal the ticket's barrier
    pub prev_manifest_digest: Option<[u8; 32]>,
    pub manifest: ObjectReceipt,                        // the manifest object (§3.11)
    pub manifest_readback: ManifestReadback,            // CP-005 re-read and re-hashed the stored manifest
    pub segments: Vec<SegmentReceipt>,                  // per partition, contiguous
    pub snapshot_parts: Vec<ObjectReceipt>,
    pub inventory: InventoryCommitment,                 // Merkle root, records, stored_bytes, parts
    pub data: ReceiptCommitment,                        // Merkle root over new data-object receipts
    pub protection: ProtectionCommitment,               // protection_generation watermark, state digest, ledger frontier
    pub key_dependencies_digest: [u8; 32],
    pub key_dependencies: Vec<KeyDependency>,          // §3.11 entries hashed into the digest; indexed at A-commit (§3.12.1)
    pub extension_state_digest: [u8; 32],
    pub encryption: BackupEncryption,
}
pub struct SegmentReceipt { pub partition: u16, pub from_exclusive: u64, pub to_inclusive: u64,
                            pub events: u32, pub object: ObjectReceipt }
pub struct ObjectReceipt {
    pub key: RepoKey, pub size: u64, pub sha256: [u8; 32],
    pub dest_version_id: Option<String>, pub etag: String,
    pub retain_until_ms: Option<u64>, pub lock_mode: Option<LockMode>,
    pub durability: DurabilityClass,                     // §3.9.3
    pub binding_mac: [u8; 32],                           // §3.9.3
}
pub struct CheckpointAcceptance {
    pub checkpoint_id: CheckpointId, pub seq: u64, pub barrier_ts: u64,
    pub manifest_digest: [u8; 32], pub accepted_commit_ts: u64,
    pub signer: ServiceInstanceRef,                     // SEAM-02: the accepting nv-stx-storage (node + role)
    pub signer_spki_sha256: [u8; 32],                   // SEAM-13 certificate SPKI digest of that storage identity
    pub signature: Vec<u8>,
}
pub struct ManifestReadback {
    pub key: RepoKey, pub sha256: [u8; 32], pub size: u64,
    pub dest_version_id: Option<String>,
    pub read_after_receipt_index: u32,                  // index of the last data/segment receipt it follows
    pub binding_mac: [u8; 32],                          // same receipt key as ObjectReceipt (§3.9.3)
}
pub struct InventoryCommitment {
    pub merkle_root: [u8; 32],                          // §3.10.3 tree over sorted InventoryPart entries
    pub records: u64, pub stored_bytes: u64,            // Full: totals at barrier; Incremental: see added/removed
    pub added: u64, pub removed: u64,                   // Incremental only; 0 for Full
    pub parts: Vec<ObjectReceipt>,                      // the inv/<seq>/ objects
}
pub struct ReceiptCommitment {
    pub merkle_root: [u8; 32],                          // over (key ‖ sha256 ‖ size) of every new rec/ object
    pub objects: u64, pub bytes: u64,
}
pub struct ProtectionCommitment {
    pub generation_watermark: u64,                      // highest protection_generation included (SEAM-06)
    pub state_digest: [u8; 32],                         // SHA-256 over sorted (identity_digest ‖ retain_until ‖ hold ‖ mode)
    pub ledger_frontier: Option<u64>,                   // last ledger_seq covered when sync_scope >= ProtectionOnly
}
```

Acceptance checks, evaluated by the pure function `nv-stx-backup::proposal::validate(&proposal, &BackupState, &PolicySnapshot) -> Result<Accepted, BakError>` and called by `kernel::protection::recovery::accept_checkpoint` inside one MD transaction scoped to the namespace [PROPOSED; each check realises the cited ARCH rule]:

| # | Check | Failure code | Source |
|---|---|---|---|
| A1 | Caller is the admitted CP-005 provider session; `builder_fence` equals `BackupState.builder_fence` | `BAK_PROPOSAL_FENCED` | Fencing (MVP §12 L973) |
| A2 | `namespace`, `policy`, `repository` equal the ticket and the scope; repository descriptor binds this namespace | `BAK_SCOPE_MISMATCH` | Exact namespace (MVP §14 L997) |
| A3 | `policy_generation` and the namespace profile/provider-profile generation are current | `BAK_PROPOSAL_STALE` | Current profile (MVP §14 L997) |
| A4 | `attempt`, `seq == accepted_seq + 1`, `kind`, `base_seq` and `barrier_digest` equal the open ticket in `BackupState.open`; the ticket's snapshot lease is `Active` | `BAK_PROPOSAL_STALE`, `BAK_SNAPSHOT_FENCED` | Valid committed history (MVP §14 L997; MVP §6 L405) |
| A5 | Barrier dominates the previous accepted barrier | `BAK_BARRIER_INVALID` | Ordering (MVP §14 L1007) |
| A6 | For every partition `p`, `segments` cover exactly `(prev.vector[p], vector[p]]` without gap or overlap, and `events` per segment equals `to - from` | `BAK_PROPOSAL_GAP` | Verified barrier across partitions (MVP §14 L1007) |
| A7 | `prev_manifest_digest` equals the accepted predecessor's manifest digest (hash chain); `Full` may start a new chain only at `base_seq == seq` | `BAK_CHAIN_BROKEN` | Coherent history (ADMIN §9.4 L317) |
| A8 | Every `ObjectReceipt` has a durability class allowed by the destination profile and a valid `binding_mac` for `(namespace, repository, seq, key, sha256)` | `BAK_RECEIPT_INVALID` | Receipt after the durability boundary (CPD §3 L123) |
| A9 | `manifest_readback.sha256 == manifest.sha256`, readback is newer than the last data receipt, and the manifest's own commitments equal the proposal's | `BAK_CHECKPOINT_NOT_DURABLE` | Destination can reconstruct (MVP §14 L1005) |
| A10 | `protection.generation_watermark` ≥ the namespace protection generation at `barrier_ts` (read in the snapshot); when `sync_scope ≥ ProtectionOnly`, `ledger_frontier` ≥ ledger entries with `commit_ts ≤ barrier_ts` | `BAK_PROTECTION_INCOMPLETE` | Restrictive update not protected until durable (MVP §14 L1005, L1013) |
| A11 | `encryption` equals the policy's `backup_encryption` (explicit `None` or the selected suite and key version) | `BAK_PROPOSAL_STALE` | Explicit encryption or `none` (MKT §16 L718) |
| A12 | Policy is `Active` (a paused policy cannot accept) | `BAK_POLICY_PAUSED` | Pause never manufactures a checkpoint (ADMIN §9.4 L317) |
| A13 | Inventory commitment for `Full` equals the kernel's recount of reachable records at `barrier_ts` (count and stored bytes); for `Incremental`, added/removed counts match the delta; `key_dependencies` hash to `key_dependencies_digest` and name every key version that a counted record's `key_ref` or `0x26` superseding envelope needs | `BAK_PROPOSAL_GAP` | Protected chunk inventories (MVP §14 L1007); key versions retained while backups depend on them (MVP §10 L680) |

**A-commit** (one transaction, then two follow-ups) [PROPOSED]:

1. Write `Checkpoint{state: Accepted, …}` and `BackupState.accepted = {seq, barrier, manifest_digest}`, clear `BackupState.open`, recompute the reclaim floor (§3.12), upsert the `0xB0` kind `0x0B` `BackupKeyDependency` entry of every listed key version (§3.12.1), emit `bak.checkpoint.accepted` into the audit capture of the same transaction [ARCH] backup checkpoints are audited (MVP §16 L1091).
2. After commit: acknowledge the outbox consumer up to `vector` with the consumer fence (SEAM-03 `ack_outbox`); acknowledging before acceptance is forbidden.
3. After commit: release the snapshot lease; return the signed `CheckpointAcceptance`; CP-005 writes the seal object (§3.10).

A rejected proposal writes `Checkpoint{state: Rejected, code}` and `bak.checkpoint.rejected`; pins, lease and outbox frontier are unchanged, so nothing needed for the next attempt is released [ARCH] (MVP §14 L1007).

```mermaid
sequenceDiagram
  participant C as CP-005
  participant K as kernel::protection (nv-stx-storage)
  participant M as CP-019 / TiKV-PD
  participant D as Destination
  C->>K: OpenCheckpoint(policy, gen, fence)
  K->>M: open_snapshot(BackupReader) ; recovery_barrier(lease)
  M-->>K: lease(T), vector
  K->>M: txn: BackupState.open = ticket
  K-->>C: CheckpointTicket(seq, kind, barrier, lease)
  loop per partition and per touched key
    C->>K: ReadEvents / ReadKeysAtBarrier / ReadSnapshot / FetchRecords
    K-->>C: scoped data (purpose Backup)
    C->>D: PUT rec/, seg/, snap/, inv/ (If-None-Match, checksum, retention)
    D-->>C: 200 + versionId + checksum
  end
  C->>D: PUT ckpt/seq.mf ; GET ckpt/seq.mf (readback)
  C->>K: ProposeCheckpoint(proposal)
  K->>M: txn: checks A1-A13, Checkpoint=Accepted, BackupState.accepted, audit
  K->>M: ack_outbox(vector) ; release_snapshot(lease)
  K-->>C: CheckpointAcceptance (signed)
  C->>D: PUT ckpt/seq.seal
```

### 3.9 Destinations, grants and receipts

#### 3.9.1 Destination kinds

| Kind | Allowed when | Durability boundary | Tag |
|---|---|---|---|
| `NvStxCluster` (reference) | Destination cluster admitted by the operator; destination bucket has Object Lock enabled; one destination namespace per source namespace | The destination's S3 success, which nv-stx returns only after `Committed` under its declared durable profile (SEAM-05) | [ARCH] another nv-stx cluster as initial reference target; transfer, authentication, retention and repository profile pinned in M0 (CPD §3 L121); matching namespace isolation (MVP §14 L1001); [PROPOSED] the admission condition, the Object Lock requirement and one destination namespace per source namespace |
| `QualifiedS3` | A qualification record exists for the exact endpoint/service profile covering scoped access, representation/encryption mode, retention and recovery behaviour | As recorded in the qualification record (for example: success + version ID + checksum match + retention readback) | [ARCH] (MVP §14 L1003; CPD §3 L121) |
| `DevelopmentLoopback` | Development mode only | Same as `NvStxCluster` | [PROPOSED] same failure domain; never reported as independent (§9) |

Destination-side shared media and service infrastructure are permitted; dedicated physical media, volumes or database instances per namespace are neither required nor offered [ARCH] (MVP §14 L1003).

```rust
// crates/nv-stx-backup/src/destination.rs   [PROPOSED]
pub struct DestinationProfile {
    pub kind: DestinationKind,                     // NvStxCluster | QualifiedS3{qualification_id} | DevelopmentLoopback
    pub egress_grant: EgressGrantId,               // SEAM-12 §3.5 E-11 grant (EXT 0x0049 `xg`); its `destination: Destination`
                                                   // (Host{name, port}) is the repository endpoint; never a SEAM-12 `EndpointRef`/`ListenerRef`
    pub addressing: Addressing,                    // VirtualHost | Path
    pub trust: ExternalPeerTrustRef,               // SEAM-13 ExternalPeerTrust
    pub credential: SecretRef,                     // = the paired ConnectorEgressPolicy.credential (SEAM-16 §3.24), Injected
                                                   // by the broker; namespace-scoped, write-only (ADMIN §9.2 L284)
    pub bucket: String, pub prefix: String,        // repository root = <bucket>/<prefix>/nvstx-bak/v1/<repository_id>/
    pub object_lock: ObjectLockMode,               // Compliance | Governance
    pub conditional_create: bool,                  // If-None-Match: * qualified
    pub checksum: ChecksumAlg,                     // Sha256 (required in v1)
    pub multipart_threshold: u64,                  // bytes, default 64 MiB
    pub part_size: u64,                            // bytes, default 16 MiB
    pub max_object: u64,                           // bytes, from qualification
    pub durability: DurabilityClass,               // §3.9.3
    pub qualification: Option<QualificationRef>,   // S/qualification-manifests (SEAM-17)
}
```

#### 3.9.2 Grants

| Rule | Tag |
|---|---|
| Destination grants and logical repositories are namespace-scoped | [ARCH] (MVP §14 L1001) |
| The grant is a SEAM-12 §3.5 `EgressGrant` (`EgressGrantId`, EXT 0x0049 `xg`) with `owner = Provider("cp-005")`, `purpose` E-11, `plane = External`, `destination = Host{name, port}` of the repository endpoint and `redirects = Deny`, paired with a SEAM-16 §3.24 `ConnectorEgressPolicy` whose `namespace` is the source namespace, `methods` = {PUT, GET, HEAD, and DELETE for thinning}, `path_prefix` = the repository root, `credential` = the namespace `SecretRef` and `credential_mode = Injected`; both are kept in the MD `0x0E` Destination record (SEAM-16 §3.8) named by `BackupPolicy.destination.dest_id`; CP-005 is the only holder | [PROPOSED] |
| The destination credential is scoped at the destination to the repository prefix of that one namespace (a destination namespace per source namespace for `NvStxCluster`) | [PROPOSED] realising [ARCH] no foreign records (MVP §14 L1003) |
| Export destinations and backup destinations pass the same centralized policy check | [ARCH] centralize policy checks for export destinations (MVP §4 L345) |
| Destination configuration offers connection qualification and status and never reads back a secret | [ARCH] (COV §2 L64 API-B32; ADMIN §9.2 L284-L285) |
| Granting or revoking a destination emits `bak.destination.granted`/`revoked` | [ARCH] administrator actions are audited (MVP §16 L1091); [PROPOSED] kind names (`bak.destination.granted` is already in the SEAM-18 §3.6 registry; `.revoked` is added by this document) |

#### 3.9.3 Destination receipts

[ARCH] A destination receipt is accepted only after the declared durability boundary; reconnect and retries preserve record identity and scope (CPD §3 L123). [PROPOSED] Because the kernel cannot see the destination's HTTP response, receipts are provider evidence made tamper-evident and non-replayable:

| Field | Rule |
|---|---|
| `durability` | `DestinationCommitted` (nv-stx) or `QualifiedS3Durable{qualification_id}`; any other value is rejected (A8) |
| `binding_mac` | HMAC-SHA-256 under the ticket's per-attempt receipt key `rk = HKDF-SHA-256(provider_session_secret, "nvstx-bak-receipt-v1" ‖ namespace ‖ repository ‖ attempt)` over `seq ‖ key ‖ size ‖ sha256 ‖ dest_version_id`; the kernel derives the same key and recomputes it, so a receipt cannot move between namespaces, repositories or attempts. `provider_session_secret` is 32 random bytes the kernel generates when the CP-005 provider session is admitted (`HELLO_ACK` of SEAM-16 §3.19.5), held only in the memory of nv-stx-storage and the CP-005 process, never persisted and replaced on every reconnect; an attempt opened under an earlier session is resumed (`renew`) only after CP-005 re-reads the size, checksum and version ID of each object already written (destination `HEAD`) and recomputes its MACs under the new session's key; old MACs are never accepted. [PROPOSED] For a destination that stores no checksum (an nv-stx destination, SEAM-07 OD-MD-33 (a)), the renew `HEAD` verifies `size` and `dest_version_id` against the receipt the kernel accepted earlier for that `seq`/`key`, and the new MAC is computed over the `sha256` of that accepted receipt, never one read back. Content is proved only by the §3.11 manifest readback. A size or version mismatch abandons that object, which is rewritten under the new attempt. The ETag is never used as a checksum. |
| Readback | The manifest is re-read after all other objects; its digest commits to every other object's digest (§3.11), so one verified readback covers the set |
| Trust | CP-005 is a trusted product provider; a receipt binds operation, scope and generation but does not prove that the provider or destination flushed media [ARCH] (MVP §20 L1440); the whole provider-plus-kernel protocol is qualified [ARCH] (MVP §14 L997) |

### 3.10 Repository layout and object formats

#### 3.10.1 Object keys

Repository root `<bucket>/<prefix>/nvstx-bak/v1/<repository_id>/` [PROPOSED; layout in `schemas/formats/bak/repository-layout.v1.toml`]:

| Key under root | Kind | Written | Immutable |
|---|---|---|---|
| `repository` | 1 RepositoryDescriptor | At activation | yes |
| `ckpt/<seq:016x>.mf` | 2 Manifest | Per checkpoint | yes |
| `ckpt/<seq:016x>.seal` | 8 Seal | After acceptance | yes |
| `seg/<partition:04x>/<from:016x>-<to:016x>.sg` | 3 Segment | Per partition per checkpoint | yes |
| `snap/<seq:016x>/<part:08x>.sp` | 4 SnapshotPart (`Full` or `Delta`) | Per checkpoint | yes |
| `inv/<seq:016x>/<part:08x>.iv` | 5 InventoryPart | Per checkpoint | yes |
| `rec/<rid_hex[0..2]>/<record_id>.rc` | 6 DataRecord | Once per RecordId | yes |
| `ledger/<ledger_seq:016x>.pl` | 7 LedgerEntry | Per protection change (sync) | yes |
| `sync/<partition:04x>/<from:016x>-<to:016x>.ss` | 9 SyncSegment | Per synchronous group commit | yes |

Every object is written once with `If-None-Match: *` where `conditional_create` is qualified, an `x-amz-checksum-sha256`, and destination Object Lock retention [PROPOSED]. Retention uses the destination bucket's default retention period (relative days) rather than an absolute `retain-until` computed from the source card clock, unless the source has qualified time (SEAM-06 §3.15) [PROPOSED]. A repeated write of the same key must carry identical bytes (deterministic encoding), so retries are idempotent [ARCH basis] (CPD §3 L123).

#### 3.10.2 Common container (`NXBK`)

All multi-byte integers big-endian [PROPOSED]:

| Offset | Size | Field | Rule |
|---|---|---|---|
| 0 | 4 | `magic` | `0x4E 0x58 0x42 0x4B` ("NXBK") |
| 4 | 1 | `object_kind` | 1 repository, 2 manifest, 3 segment, 4 snapshot-part, 5 inventory-part, 6 data-record, 7 ledger-entry, 8 seal, 9 sync-segment, 10 export-header, 11 export-object, 12 export-manifest; others ⇒ reject |
| 5 | 1 | `format_major` | 1 |
| 6 | 2 | `format_minor` | 0 |
| 8 | 2 | `header_len` | ≥ 80 and ≤ 4,096 |
| 10 | 2 | `flags` | bit 0 body encrypted; bit 1 signed trailer; others zero |
| 12 | 16 | `tenant_id` | Source tenant |
| 28 | 16 | `namespace_id` | Source namespace; never zero |
| 44 | 16 | `repository_id` | Or `export_id` for kinds 10-12 |
| 60 | 8 | `checkpoint_seq` | 0 when not applicable |
| 68 | 2 | `encryption_code` | SEAM-02 §3.11 encryption-family code: `0x0201` explicit `none`; `0x0203` `aes-256-gcm-seg-v1` (first-party row, SEAM-02 §3.11); the suite version is fixed by the code [PROPOSED]. `0x0000`, a code outside family `0x02` or an unknown code ⇒ reject, never read as none [ARCH] (MVP §4 L339). `flags` bit 0 is set exactly when the code is not `0x0201` [PROPOSED] |
| 70 | 2 | `required_caps_count` (n) | |
| 72 | 2n | `required_caps` | Unknown ⇒ reject the object [ARCH] (MVP §4 L333, L339) |
| 72+2n | 4 | `ext_len` | |
| 76+2n | `ext_len` | `ext` | TLVs `type:u16 len:u16 value`; type `0x0001` `backup_dek_envelope` (when encrypted), `0x0002` `part_mode` (1 Full, 2 Delta), `0x8000-0x8FFF` reserved for the confidential layer (freshness anchor, recipient) |
| header_len-4 | 4 | `header_crc32c` | Over bytes `0 .. header_len-4` |
| header_len | var | `body` | Kind-specific; AEAD ciphertext when bit 0 set |
| end-32 | 32 | `object_sha256` | Over every preceding stored byte |

When `encryption_code = 0x0203` [PROPOSED]: a fresh 256-bit DEK per object, wrapped under the namespace `backup-wrap` intermediate key (SEAM-15 purpose `0x0006`, role `BackupWorker`); body split into 1 MiB frames, each AES-256-GCM with nonce `frame_index:u32 ‖ 8 zero bytes` (unique per DEK) and AAD `header bytes ‖ frame_index`. The wrapped DEK, key version and wrap algorithm sit in TLV `0x0001`. Wrap construction follows OD-KEY-02. [PROPOSED] The `backup-wrap` lease is held by nv-stx-storage under the `BackupWorker` role (SEAM-15 OD-KEY-19 recommends that this role runs in nv-stx-storage); the kernel wraps each per-object DEK and hands CP-005 only that DEK and its envelope through `RecoveryHost::backup_key`, scoped to the ticket. Whether CP-005 may hold plaintext per-object DEKs or the kernel must encrypt bodies itself is OD-BAK-21. [ARCH] Backup key hierarchies follow the KMS contract (MVP §10 L708) and backup encryption is a selected capability, not implicit (MVP §10 L649; CPD L55).

**Container codec as built on main** (S4.18 task 3, #2362; `nv-stx-backup::container`, CT-BAK-01 golden against this table; the body codecs, the body AEAD and the signed trailer are later slices) [PROPOSED] (1.0, 15 November 2026). Each rule below is fail-closed, and where the table leaves a choice open, this is the choice the code makes:

- **Decode order.** A reader checks the `object_sha256` trailer over every preceding byte first, so a corrupted object reads as nothing. Then it checks `magic`, `object_kind`, the format version and `header_len`, then `header_crc32c`, then the field rules. Fewer than 80 + 32 bytes is truncated.
- **Format version.** `format_major` 1 and `format_minor` 0 only; no minor change is defined.
- **One encoding per container.**
  - `header_len` is exactly the header's content: the TLVs end at the CRC, with no padding.
  - TLVs are strictly ascending by type, with no duplicate.
  - A repeated encode of one container is byte-identical (INV-BAK-22).
  - The writer refuses whatever a reader refuses, and refuses a header over 4,096 bytes.
- **IDs.** `tenant_id`, `namespace_id` and `repository_id` (or `export_id`) are each never zero (INV-BAK-27).
- **Flags.** Bit 1 (signed trailer) is refused until §3.11 defines the trailer's layout: such a container is never decoded without its signature. Every bit other than 0 and 1 is zero.
- **Capabilities.** No `required_caps` code is registered yet, so any listed capability is unknown and refused (INV-BAK-09).
- **TLVs.**
  - `0x0001` `backup_dek_envelope` is present exactly when bit 0 is set.
  - `0x0002` `part_mode` is one byte, 1 or 2, on kind 4 only.
  - The confidential range `0x8000-0x8FFF` is refused by this baseline build, and so is any other type.
- **SHA-256.** The caller supplies the SHA-256; the crate itself has no crypto dependency.

#### 3.10.3 Segment, snapshot, inventory and data bodies

| Kind | Body | Tag |
|---|---|---|
| 3 Segment | Fixed prefix `partition:u16 ‖ from_exclusive:u64 ‖ to_inclusive:u64 ‖ events:u32`, then frames `frame_type:u8 ‖ flags:u8 ‖ len:u32 ‖ bytes ‖ crc32c:u32`: type `0x01` OutboxEvent (the MD OutboxEvent value bytes exactly as stored, including its MD value header), type `0xFF` trailer `{frames:u32}`; events strictly ordered by `commit_order` with no gap | [PROPOSED] |
| 4 SnapshotPart | Frames type `0x10` `{family:u8, tuple_len:u16, tuple, value_len:u32, md_value_bytes}` sorted by key; in `Delta` mode type `0x11` tombstone `{family, tuple}`; MD value bytes keep their header, so `schema_id`, `schema_version`, owner and `value_protection` survive verbatim (sealed metadata stays sealed) | [PROPOSED]; owner checks on import [ARCH] (MVP §6 L492) |
| 5 InventoryPart | Sorted entries `record_id[16] ‖ stored_len:u64 ‖ sha256[32] ‖ representation:u16 ‖ security_domain[16] ‖ op:u8` (`op` 1 present/added, 2 removed); part ≤ 1,000,000 entries | [PROPOSED] |
| 6 DataRecord | The stored record bytes from encoded fetch (SEAM-04), unchanged | [ARCH] copy immutable chunks with transform descriptors and envelopes (MVP §14 L1005) |
| 8 Seal | `CheckpointAcceptance` (protobuf) signed by the storage service identity | [PROPOSED] |

Merkle roots [PROPOSED]: binary SHA-256 tree over the sorted leaf list, leaf = `SHA-256(0x00 ‖ entry)`, node = `SHA-256(0x01 ‖ left ‖ right)`, odd node promoted to the next level unchanged; empty root = `SHA-256("NXBK-empty")`. As built (#2362, `container::merkle_root`): the leaves must be strictly ascending; an unsorted or duplicated list is refused, never sorted or deduplicated [PROPOSED] (1.0, 15 November 2026).

#### 3.10.4 Repository thinning

[PROPOSED] Thinning removes PITR points (manifests and seals) only after their Object Lock retention ends and only when no retained checkpoint's chain needs them; a data object is deletable only when no retained manifest's inventory lists it. The repository garbage collector (`collect_repository`) runs per repository, reads only that repository and never deletes inside another namespace's prefix [ARCH basis] (MVP §14 L1001, L1003).

### 3.11 Backup manifest v1

[ARCH] Backup manifests carry format/representation versions and authenticated namespace/security-domain context (MVP §4 L339); the trust class is bound into backup manifests (CONF §1.2 L46); backups include package references, schema identifiers, binding state, checkpoints, receipts and trust-policy references with namespace ownership and the backup profile's explicit encryption or `none` (MKT §16 L718); private bindings, provider references, processing receipts and source lineage are included (MVP §14 L999); profile identity and claim coverage are exposed in backup/restore from M1 (MVP §4 L345).

`schemas/formats/bak/manifest.v1.proto`, body of an `NXBK` kind-2 object with signed trailer [PROPOSED shape]:

```rust
// crates/nv-stx-backup/src/manifest.rs   [PROPOSED]
pub struct BackupManifest {
    // identity and chain
    pub repository: RepositoryId, pub checkpoint_id: CheckpointId, pub seq: u64,
    pub kind: CheckpointKind, pub base_seq: u64, pub prev_manifest_digest: Option<[u8; 32]>,
    // source context
    pub source: SourceContext,
    pub barrier: BarrierVector,
    pub protection: ProtectionCommitment,
    // formats and schemas
    pub formats: FormatVersions,
    pub schema_ids: Vec<SchemaUse>,                  // {schema_id: u16, version: u16, family: u8, count: u64}
    // contents
    pub segments: Vec<SegmentReceipt>,
    pub snapshot_parts: Vec<ObjectReceipt>,
    pub inventory: InventoryCommitment,
    pub data: ReceiptCommitment,
    // extension state, keys, encryption
    pub extension_state: ExtensionStateSummary,
    pub keys: KeyDependencies,
    pub backup_encryption: BackupEncryption,         // None (explicit) | Encrypted{suite, key_version, provider}
    // provenance
    pub writer: WriterIdentity,                      // CP-005 service identity, release digest
    pub restored_from: Option<RestoreLineage>,       // {source_repository, source_seq, restore_id}
    pub created_tso: u64,                            // advisory, not a recovery ordering input
}
pub struct SourceContext {
    pub deployment_id: MetadataDeploymentId,         // SEAM-02 0x002C `mx`; SEAM-03 `md_deployment_id` (OD-MD-11)
    pub cluster_id: ClusterId,
    pub tenant: TenantId, pub namespace: NamespaceId,
    pub profile: NamespaceProfileRef,                // SEAM-02: {profile_id, profile_version: ProfileVersion (u64), trust_class}
                                                     // trust_class: TrustedInfrastructure | ConfidentialNamespace
    pub security_domains: Vec<SecurityDomainSummary>,// {id, mode: None | Encrypted{suite}, bucket_encryption_profiles}
    pub namespace_epoch_at_barrier: NamespaceEpoch,  // from 0x0F NamespaceFence in the snapshot
    pub policy_generation: PolicyGeneration,         // SEAM-02 newtypes: u64 on the wire, 0 rejected on decode
    pub provider_profile_generation: ProviderProfileGeneration,
    pub outbox_partitions: u16,
}
pub struct FormatVersions {
    pub md_key_format: u8, pub md_value_header: u8,  // SEAM-03 §3.4-§3.5
    pub pf_record_format: (u16, u16), pub pf_manifest_page: (u16, u16), // SEAM-04
    pub outbox_event: (u16, u16), pub bak_container: (u8, u16),
}
pub struct ExtensionStateSummary {
    pub bindings: Vec<BindingSummary>,     // {binding_id, generation, release_digest, schema_digest, desired, effective}
    pub package_refs: Vec<PackageRef>,     // {package_id, release_digest, version}
    pub provider_refs: Vec<ProviderRef>,   // {family, release_digest} incl. CP-009/010/011 decoders recorded
    pub trust_policy_refs: Vec<TrustPolicyRef>,
    pub revocation_floors: Vec<(ScopeRef, u64)>,
    pub state_schemas: Vec<SchemaRef>,     // binding state / checkpoint schemas
}
pub struct KeyDependencies {
    pub entries: Vec<KeyDependency>,       // {security_domain, bucket_encryption_profile, purpose, key_id, key_version, provider, wrap_alg}
                                           // one per key version a record envelope, 0x26 superseding envelope, sealed
                                           // metadata value or backup-wrap envelope of this checkpoint needs
    pub digest: [u8; 32],
}
```

| Rule | Tag |
|---|---|
| A manifest names key versions and carries envelope metadata only; it never contains unwrapped key material, KMS roots or secret values | [ARCH] no root export (ADMIN §9.4 L315); [PROPOSED] |
| `backup_encryption = None` is written explicitly and reported; it never implies the source is plaintext (`security_domains[].mode` states that separately) | [ARCH] (MVP §14 L1001; MVP §10 L649) |
| The manifest is signed by the CP-005 service identity (algorithm from SEAM-13's profile; ML-DSA when that profile is admitted) and its digest commits to every listed object digest; the seal adds the storage kernel's acceptance signature | [ARCH] authenticated recovery artifacts (MVP §6 L466); [PROPOSED] mechanism (OD-BAK-04) |
| `profile.trust_class = ConfidentialNamespace` manifests are written only by a qualified confidential profile; a baseline restore rejects them | [ARCH] (CONF §1.2 L46; MVP §4 L333) |
| Confidential freshness anchors (latest trusted checkpoint kept in an independent domain) occupy reserved TLV `0x8000-0x8FFF`; baseline writes none | [ARCH] confidential obligation to keep encrypted backups, key recovery and the latest trusted checkpoint in independent failure domains (CONF §5.6 L251; CONF §12 L427); [PROPOSED] TLV reservation |

### 3.12 Source pins and backup leases

[ARCH] Never discard source data or log ranges still needed by an unfinished backup checkpoint (MVP §14 L1007); register every backup metadata reader's protected timestamp before admitting its reads (MVP §6 L403); object/chunk pins and MVCC retention are separate obligations (MVP §6 L405); protect every incomplete backup checkpoint (MVP §10 L748); compaction removes old segments only after backups no longer need them (MVP §10 L752).

| Pin | Holder | Protects | Released | Tag |
|---|---|---|---|---|
| Snapshot lease (`ProtectedTimestampLease` kind `BackupReader`, SEAM-03) | Kernel on behalf of the open ticket | MVCC versions at `barrier_ts` | Acceptance or abandonment; fenced on expiry (then the attempt fails explicitly) | [ARCH] (MVP §6 L403-L405) |
| Outbox consumer frontier (`bak:<policy_id>`, mandatory) | Kernel | Events after the last accepted vector | Acknowledged only after acceptance | [ARCH] (MVP §14 L1005-L1007) |
| Record reclaim floor | Kernel, per namespace | Records retired after the floor | Floor advances with acceptance | [PROPOSED] below, realising [ARCH] (MVP §14 L1007) |
| Builder lease | `BackupState.builder_fence` | Single active builder per policy | Lease expiry; a new holder increments the fence | [PROPOSED] |
| Repository retention | Destination Object Lock | Repository objects | Retention end plus thinning (§3.10.4) | [PROPOSED] |

Reclaim floor [PROPOSED]. For each policy in `Active` or `Paused` state:

```
floor(policy) = accepted.barrier_ts            if a checkpoint was accepted
              = open_full.barrier_ts           else if a Full ticket is open
              = policy.activated_ts            otherwise
reclaim_floor(namespace) = min(floor(policy)) over its policies, or None when it has none
```

The kernel reclamation guard (SEAM-05 §3.23 "Backup pin" row and INV-IO-33; CP-017 proposals, MVP §10 L746) admits retiring a record only if `retiring_since_ts ≤ reclaim_floor(namespace)`, where `retiring_since_ts` is, as SEAM-03 §3.15 defines it, the `GcSnapshot` timestamp at which CP-017 found the record unreachable: an upper bound on the commit at which it last became unreachable, never earlier than that commit. Proof sketch: the record was unreachable at `retiring_since_ts` and stayed so, so `retiring_since_ts ≤ floor` means it is not reachable at any open barrier (all open barriers are later than the floor); a record reachable at an accepted barrier is already in the repository. Because the timestamp is never earlier than the real moment, the check is conservative. This needs no per-record pin writes; it needs `retiring_since_ts` on the reclamation candidate (interface requirement on SEAM-03/SEAM-05, OD-BAK-07).

| Rule | Tag |
|---|---|
| Pausing a policy keeps every pin; `pinned_bytes` grows and is reported | [ARCH] pause never manufactures a checkpoint (ADMIN §9.4 L317); [PROPOSED] |
| Required backup protection may throttle new work (outbox backpressure, lag throttle) but is never dropped to free space | [ARCH] (MVP §6 L405) |
| Deleting a non-required policy releases its pins in the deleting transaction; a required policy cannot be deleted by a namespace administrator (`BAK_POLICY_REQUIRED`) | [ARCH] required backup not disableable (MVP §1 L24; CPD L53); [PROPOSED] mechanism |
| Snapshot lease duration for `Full` is bounded by SEAM-03 (default maximum 24 h); a `Full` that cannot finish inside it is abandoned and reported, never completed from a newer snapshot | [ARCH] (MVP §6 L405); OD-BAK-12 |

#### 3.12.1 Key-version dependencies of retained backups

[ARCH] Preserve recoverable key versions for retained backups and retain independently recoverable old key versions while backups depend on them (MVP §10 L645, L680); required key versions block destructive teardown (MVP §6 L464). SEAM-06 §3.18 computes `KeyRetentionClearance` from the SEAM-24 `KeyDependency` entries of every backup that must stay restorable, read in one SEAM-03 snapshot, and SEAM-22 §3.20 guard 3 refuses destruction on a data-backup dependency. [PROPOSED] Manifests at the destination are not readable by that scan, so the kernel keeps an MD-resident index:

| Item | Rule |
|---|---|
| Record | `0xB0` kind `0x0B` `BackupKeyDependency`, key `(key_id, sub = key_version)` (§3.3); value `{security_domain, purpose, provider, repositories: Vec<{repository_id, first_seq, last_seq, state: Live \| Retiring}>}` with one element per repository whose retained manifests list the version |
| Written | In the A-commit transaction (§3.8 step 1) from the accepted proposal's `key_dependencies`: insert the entry or extend `last_seq` for that repository |
| "Must stay restorable" | Referenced by a checkpoint whose manifest is still held in its repository, that is, not yet removed by `collect_repository` after its Object Lock retention ended (§3.10.4) |
| Shrunk or deleted | Only when a kernel-verified `RepositoryGcReport` shows that no retained manifest of that repository lists the version; deleting a policy moves it to `Retiring` (§3.5.1), marks its repository elements `Retiring` and keeps them until thinning removes those manifests; the entry is deleted when its `repositories` list is empty. There is no operator or administrator override: a dependency ends only through this thinning (SEAM-22 §3.20 guard 3) |
| Restore | Never shrinks: `Rollback` keeps the live entries and adds the restored ones; `Replace` and DR write the restored entries (§3.7.4) |
| Clearance | The kernel issues no `KeyRetentionClearance` for a `KeyRef` that matches any entry (SEAM-06 §3.18); INV-BAK-28 |

### 3.13 Synchronous remote-commit and protection ledger

[ARCH] An optional synchronous remote-commit profile can target zero loss of acknowledged writes at the cost of WAN latency and destination availability in the write path (MVP §14 L1009). [ARCH] A profile promising recovery of every acknowledged protection change must synchronously persist those changes to an independent, namespace-private protection ledger before acknowledging them (MVP §14 L1013). [PROPOSED] Both use the IO `pre_ack` gate position that SEAM-05 reserves, and the `ProtectionChangeEvent` that SEAM-06 emits in the same transaction as every protection change.

```rust
// crates/nv-stx-backup/src/ledger.rs   [PROPOSED]
pub struct SyncSegmentRequest {
    pub namespace: NamespaceId, pub policy: BackupPolicyId, pub repository: RepositoryId,
    pub partition: u16, pub from_exclusive: u64, pub to_inclusive: u64, pub commit_ts: u64,
    pub events: Vec<OutboxEventBytes>, pub values: Vec<KeyValueAtCommit>, pub new_records: Vec<RecordId>,
}
pub struct ProtectionLedgerEntry {
    pub namespace: NamespaceId, pub policy: BackupPolicyId, pub repository: RepositoryId,
    pub ledger_seq: u64, pub prev_entry_digest: [u8; 32],   // per-policy chain (§3.3)
    pub commit_ts: u64, pub partition: u16, pub commit_order: u64,
    pub event: ProtectionChangeEvent,           // SEAM-06 §3.18
    pub protection_generation: u64,
}
```

| Step | `sync_scope = ProtectionOnly` | `sync_scope = All` |
|---|---|---|
| 1 | Protection change commits locally; the same transaction takes a `ledger_seq` from `ProtectionLedgerState.next_seq` (MD `0xB0` kind `0x09`) of each policy with `sync_scope ≥ ProtectionOnly` | Mutation commits locally (event, commit_order) |
| 2 | `pre_ack`: kernel sends one `LedgerAppend` per such policy; CP-005 writes `ledger/<seq>.pl` in that policy's repository | `pre_ack`: kernel sends `SyncSegmentRequest` (group commit per partition, ≤ 2 ms batching window); CP-005 writes `rec/` objects then `sync/…ss` |
| 3 | Every policy's receipt verified (§3.9.3) ⇒ acknowledge the S3/management request | Receipt verified ⇒ acknowledge |
| Timeout (default 5 s) or destination failure | `BAK_SYNC_RECEIPT_TIMEOUT` (`outcome_unknown`, effect `committed`): the change is in force locally, unacknowledged; the client reconciles | Same; the version exists locally and is backed up asynchronously; zero loss covers acknowledged writes only |

[ARCH] Return S3 success only under the declared durable publication profile, and on an ambiguous timeout recover by commit ID and version state rather than assume failure (MVP §9 L597). [PROPOSED] Ledger entries are hash-chained and gap-free; on DR the ledger after the checkpoint's protection watermark is replayed in `ledger_seq` order (§3.15.4).

```mermaid
sequenceDiagram
  participant LB as nv-stx-lb
  participant IO as object-io / kernel
  participant C as CP-005
  participant D as Destination
  LB->>IO: PUT (namespace with sync_scope=All)
  IO->>IO: stage, protect, commit txn (event p/order)
  IO->>C: SyncSegmentRequest(p, order range, values, records)
  C->>D: PUT rec/... ; PUT sync/p/from-to.ss
  D-->>C: 200 + checksum + versionId
  C-->>IO: DestinationReceipt
  IO-->>LB: 200 OK (acknowledged)
  Note over IO,C: on timeout: 503 outcome_unknown, version committed locally
```

### 3.14 Restore

#### 3.14.1 Rules

| Rule | Tag |
|---|---|
| Restore one namespace from its own authenticated recovery artifacts, retaining ownership and retention state and issuing a new access/fencing generation; a different namespace cannot mount or reference them | [ARCH] (MVP §6 L466) |
| Restore into a fenced namespace staging domain on an eligible existing or replacement cluster, recover identity/configuration and required keys, publish one coherent checkpoint after checksum/ACL verification; never rewind a shared database or replace another namespace's records; a separate cluster is optional | [ARCH] (MVP §14 L1011) |
| Restore/import publication passes the same guards as other ingress routes | [ARCH] (MVP §9 L599; MKT L237) |
| Preserve namespace ownership, retention dates, holds, lock-policy generations (`0x0C` LockPolicy records with their generations) and the key envelopes protected versions need, through backup and restore | [ARCH] (MVP §7 L556) |
| Never make a restored protected version less protected or restart its timer from the restore date | [ARCH] (MVP §7 L556) |
| Restore preserves owner-disabled state and applies current revocation/security floors before execution; the operator supplies plugin versions, dependencies and keys; unavailable or revoked processing stays suspended | [ARCH] (MVP §14 L999; CPD L265) |
| Restore never reactivates old credentials or writer ownership, never reduces retention and never maps data into a different namespace; quarantined content keeps its access/release requirements until authorised resolution | [ARCH] (MVP §6 L466; MVP §18 L1300; MKT §16 L718) |
| Restore must be possible without the original BlueField card | [ARCH] (MVP §14 L1011; MVP §17 L1202) |

#### 3.14.2 Restore record and state machine

`RestoreRecord` (MD `0xB0` kind `0x06`, key `restore_id`) [PROPOSED]:

| Field | Type | Notes |
|---|---|---|
| `restore_id`, `operation_id` | `RestoreId`, `OperationId` | Operation from SEAM-17 §3.7 |
| `source` | `{grant: EgressGrantId, repository: RepositoryId, selector: Latest \| Seq(u64) \| AtOrBefore{tso_ms} , allow_unsealed: bool}` | `allow_unsealed` default false (OD-BAK-11) |
| `target_mode` | `Replace` \| `Rollback` | §3.14.4 |
| `scope` | `Namespace` | Bucket scope reserved (OD-BAK-08) |
| `trust_anchor` | SPKI digest of the source CP-005 / storage identities | Operator-supplied for cross-cluster restore; never trust-on-first-use |
| `plan_digest` | [u8; 32] | Binds validation and promotion to one plan |
| `stage_generation` | u64 | Fences stale staging writers |
| `state` | enum below | |
| `protection_outcome` | `Reconciled` \| `Uncertain{since}` | |
| `dependencies` | `{missing_plugins[], missing_keys[], unsupported_schemas[]}` | Reported explicitly [ARCH] (MKT §17 L752) |
| `fence_evidence` | `Option<FenceEvidenceId>` | DR only |
| `restored_levels` | `Vec<{bucket_id, logical_retained_bytes: u64, versions: u64}>` | Computed at `Staged → Verified`; copied into SEAM-25 `MeteringBoundary::Restored` at promotion (§3.15.1 step 8) [PROPOSED] |

```mermaid
stateDiagram-v2
  [*] --> Planning: POST N/restores
  Planning --> Planned: plan built, repository chain verified
  Planning --> Failed: repository unreadable / foreign / broken chain
  Planned --> Validated: kernel validation passes (§3.14.3)
  Planned --> Failed: validation fails (reported dependencies)
  Validated --> Staging: start (authorized)
  Staging --> Staged: all metadata and records written to 0x31 / staged records
  Staged --> Verified: checksums, inventory, ACL parse and ownership pass
  Staging --> Failed
  Staged --> Failed
  Planning --> Aborted: abort
  Planned --> Aborted: abort
  Validated --> Aborted: abort
  Staging --> Aborted: abort (staging discarded)
  Staged --> Aborted: abort
  Verified --> Aborted: abort
  Verified --> Promoting: promote (mgmt:namespaces.restores.promote, fence evidence for DR)
  Promoting --> Promoting: resumable batches after crash
  Promoting --> Completed: epoch advanced, writes re-enabled
  Completed --> Completed: reconcile-protection (Uncertain -> Reconciled, adds protection only)
  Failed --> [*]
  Aborted --> [*]
```

[PROPOSED] Promotion is forward-only: once `Promoting` commits its first batch it cannot be aborted, and every batch is idempotent by `(restore_id, stage_generation, batch_index)`. At most one non-terminal restore per namespace. Abort discards staged metadata in bounded batches and returns staged records to reclamation through the normal guards.

#### 3.14.3 Validation and staging

Validation checks (kernel) [PROPOSED; each realises the cited rule]:

| # | Check | Code | Source |
|---|---|---|---|
| V1 | Manifest chain from `base_seq` to the selected `seq` verifies (signatures under `trust_anchor`, digests, seals unless `allow_unsealed`) | `BAK_REPOSITORY_INTEGRITY` | Authenticated artifacts (MVP §6 L466) |
| V2 | `source.namespace == target namespace` and the repository descriptor binds it | `BAK_SCOPE_MISMATCH` | (MVP §6 L466) |
| V3 | `trust_class` and profile identity match the target namespace's immutable profile | `BAK_TRUST_CLASS_MISMATCH` | (CONF §1.2 L46) |
| V4 | Every `format`, `schema_id` and `required_cap` is readable by this release | `BAK_SCHEMA_UNSUPPORTED` | Unknown required ⇒ reject (MVP §4 L339) |
| V5 | Every `KeyDependency` is available from nv-stx-kms for the target (key retained, profile unchanged). For a DR restore or a restore under a replacement key authority, the namespace key section is first imported with SEAM-22 §3.21 R4 `ImportNamespaceSection` (source officers, M2), which leaves the key domain `Restoring` (SEAM-22 §3.8) | `BAK_KEY_DEPENDENCY_UNAVAILABLE` | Recover required keys (MVP §14 L1011); unchanged-profile key recovery without the failed card (MVP §10 L742) |
| V6 | Target storage and CP-005 identities hold current `nv-stx-verifier` admission for the namespace role | `BAK_TARGET_NOT_ADMITTED` | (MVP §3 L169; MVP §17 L1202) |
| V7 | Capacity and quota reserved for staging (SEAM-21) | `ADM_*` | Shared capacity admission (MVP §6 L460) |
| V8 | Missing or revoked plugin releases listed; they do not fail validation but their bindings will restore suspended | - (report) | (MVP §14 L999) |

Staging [PROPOSED]: CP-005 streams snapshot parts (full, then deltas up to `seq`) into MD domain `0x31` under `restore_id`; for each data record it reserves the record's **source** `RecordId` through the kernel (`reserve_record`), writes the stored bytes unchanged through `EncodedStore` into namespace-owned allocations in `Staged` state and verifies `sha256`; staged `ManifestPage` and `RecordDirectory` entries keep their RecordIds and the kernel fills only the placements of the new allocations. Keeping the RecordId is required, not a convenience: SEAM-04 binds `record_id` into the record header, the trailer and the AEAD associated data (SEAM-04 §3.11) and checks it on every read, and chunk identity is authenticated as associated data [ARCH] (MVP §10 L639; MVP §5 L375); a verbatim record filed under another ID would fail those checks and could not be re-encrypted without decrypting (OD-BAK-10 (b)). RecordIds are random 128-bit namespace-owned values, so `Replace` and DR find no collision; a RecordId that is live with different bytes fails with `BAK_REPOSITORY_INTEGRITY`. Public version IDs and `InternalGenerationId`s are preserved; IO's `PublishRestore` rejects a collision with a different live version (§3.15.1 step 2). In `Rollback` mode a record whose RecordId and identical bytes are still live in the namespace is reused through a reuse pin instead of copied (same-namespace reuse only) [ARCH basis] (MVP §10 L750).

Keys during staging [PROPOSED]: CP-005 needs `backup-wrap` `UNWRAP` (through `RestoreHost::restore_key`) only for an encrypted repository, and the kernel needs `metadata-value` `OPEN` only to verify sealed metadata (ACL parse, owner fields); both leases are held by nv-stx-storage, scoped to the `restore_id`, and DEK custody follows OD-BAK-21. Record bodies are never decrypted. For a same-cluster restore the key domain stays `Active` during staging; after an R4 import it is `Restoring`, and SEAM-22 §3.8 admits exactly these two leases while the domain is `Restoring` (`Staging`): only after V6 admission of the target nv-stx-storage identity, bound to the domain's `restore_id`, and revoked when promotion begins or the restore is aborted. Every other purpose, op and `IssueDekBatch` is refused while `Restoring`, and no lease is granted while `Promoting` (SEAM-22 §3.8, §3.10 row 3; SEAM-15 §3.13 row 3).

Verification (`Staged → Verified`): every record checksum, inventory Merkle root, manifest pages, ACL descriptor parse (CP-018 lossless parse, unsupported forms rejected), owner fields of every staged value, and bucket/key/version invariants [ARCH] checksum/ACL verification (MVP §14 L1011).

#### 3.14.4 Promotion modes

| Mode | When | Effect on live data | Tag |
|---|---|---|---|
| `Replace` | Target namespace has no live records (replacement cluster, DR, or namespace lost) | Staged state becomes the namespace | [ARCH] (MVP §14 L1011) |
| `Rollback` | Same cluster, live namespace | Staged state becomes current; **every live version under retention, legal hold or protective hold is carried forward unchanged**; live unprotected data newer than the checkpoint is removed only if the promote request carries `acknowledge_post_checkpoint_loss = true`, otherwise promotion is refused with `BAK_POST_CHECKPOINT_DATA` | [ARCH] never less protected (MVP §7 L556; MVP §14 L1013); [PROPOSED] flag (OD-BAK-05) |

### 3.15 Promotion, fencing and DR

#### 3.15.1 Promotion steps (BAK drives, LK and MD enforce)

[ARCH] Restores preserve orphaned writer-lock safety and advance the namespace fencing epoch before re-enabling writes (MVP §14 L1013); fence old writers before promotion (ADMIN §9.4 L318). [PROPOSED] Order, each step durable before the next:

1. Check the `mgmt:namespaces.restores.promote` authority (SEAM-14 §3.9; §3.18.3) and, for DR, the fence evidence (§3.15.3). Namespace → `Restoring` (SEAM-02 §3.15), refused with `DM_ILLEGAL_TRANSITION` when the namespace is `Suspended` with `suspension_reason = dr_fenced` (SEAM-02 OD-DM-21); every customer operation is rejected; LK `fence_state = promoting{restore_id}` (SEAM-06 §3.17 step 1). Staging (§3.14.3) leaves `fence_state` unchanged; `promoting` starts here. When a key domain exists it is `Restoring` until step 8 (SEAM-02 §3.15; SEAM-22 §3.8).
2. MD moves staged records from domain class `0x31` to `0x30` in bounded resumable batches. A batch carries every write-set coupling SEAM-03's commit enforces, or CP-019 refuses it with `MD_VALUE_MALFORMED` (§3.7.4, `0x45` row). Each batch is one IO `PublishRestore(RestorePublication)` transaction (SEAM-05 §3.4, §3.20) with `RestorePublication = {restore_id, stage_generation, batch_index: u32, keys ≤ 256}` (256 is the SEAM-03 §3.8 transaction bound), idempotent by `(restore_id, stage_generation, batch_index)`. Guards run in every batch: (a) version collision: a different live version under the same public version ID or `InternalGenerationId` is rejected and promotion halts in `Promoting`; (b) retention, legal hold and protective hold are never reduced, and in `Rollback` live protected versions are carried forward unchanged (§3.14.4); (c) every staged value's owner fields equal the namespace scope; (d) restored workflow locks enter `recovery_blocked` in the batch that moves them (step 3). Guards that do not re-run, with the reason: content hooks, because the bytes are the source's already-admitted records and the bindings are `Suspended(restored)` (step 7); transforms, because records are verbatim (INV-BAK-08); per-writer S3 authorization, replaced by the promote authority of step 1; writer-lock ownership, because no writer can hold a lock while `Restoring`; quota, covered by the V7 staging reservation and reconciled by SEAM-21 after promotion [ARCH] restore publication passes the same applicable guards (MVP §9 L599; MKT L237); [PROPOSED] the split.
3. LK: workflow locks in `active`/`orphaned` → `recovery_blocked` with `fencing_counter = restored counter + 2^32` and `lock_counter_floor` raised by the same `2^32`; operation locks cleared; retention dates, holds, `protection_generation`, lock-policy records with their generations and the needed key envelopes restored unchanged (SEAM-06 §3.17 steps 2-3).
4. Protection outcome (§3.15.4): `reconciled` or `uncertain` → LK `protection_state`.
5. LK: new `lock_token_key_generation`; AUZ: new access generation, restored credentials stay revoked [ARCH] (MVP §6 L466); under SEAM-03 OD-MD-31 (b), each restored `0x08` is rewritten `REVOKED` with its `0x45` in one batch (R18), and the namespace's secret rows are deleted (§3.7.4) [PROPOSED].
6. LK: `namespace_epoch = max(restored, known, evidence) + 2^32` (SEAM-06 §3.17 step 6).
7. Extension state: bindings `Suspended(restored)`; jobs held until current admission and revocation floors pass (SEAM-16 §3.27).
8. Commit LK `fence_state = active`; namespace → `Active` (or `Suspended` if it was); the key domain leaves `Restoring` to `Active` or `Suspended` to match (SEAM-22 §3.8). When metering is enabled, the same final transaction appends a SEAM-25 `metering.evidence` `MeteringBoundary{kind: Restored, restore_id, effective_ms, levels}` to partition 0 of the namespace outbox, with per-bucket storage levels that the kernel computed from the verified staged state and holds in the `RestoreRecord`, so the transaction copies values and performs no lookup (SEAM-25 §3.8, §6). NET republishes the endpoint; nv-stx-lb caches invalidated by the epoch change.
9. Policy resumes: next checkpoint is `Full` with `restored_from` lineage.
10. Audit `bak.restore.promoted`, `lk.namespace_epoch.advanced`.

```mermaid
sequenceDiagram
  participant O as Operator (nv-stxctl)
  participant A as nv-stx-agent (N/restores)
  participant K as kernel (nv-stx-storage)
  participant M as CP-019
  participant L as LK (nv-stx-locks)
  O->>A: POST N/restores/{id}/promote (Idempotency-Key)
  A->>K: authorize(mgmt:namespaces.restores.promote, plan_digest, evidence)
  K->>M: namespace -> Restoring ; fence_state=promoting
  loop batches
    K->>M: PublishRestore batch: 0x31 -> 0x30 (<=256 keys/txn)
  end
  K->>L: locks recovery-blocked ; protection_state ; token key gen ; epoch += 2^32
  K->>M: fence_state=active ; namespace -> Active ; MeteringBoundary::Restored
  K-->>A: Completed{protection_outcome}
  A-->>O: operation result
```

#### 3.15.2 Lock state after restore

[ARCH] Unresolved workflow locks remain blocked for recovery rather than silently becoming free (MVP §6 L466). [PROPOSED] BAK uses SEAM-06's `recovery_blocked` state. SEAM-03 §3.21 now also sets every unresolved writer lock to `RecoveryBlocked` (SEAM-06), so OD-BAK-06 is resolved. SEAM-03 §3.21 lists the epoch advance before the batch move, while SEAM-06 §3.17 and this document advance it after the move; because every customer operation is rejected while the namespace is `Restoring`, the order is not observable, and the SEAM-06 order governs.

#### 3.15.3 DR promotion and old-authority fencing

[ARCH] An asynchronous backup cluster is not a second lock authority; DR promotion must fence the old authority and advance the namespace epoch before accepting mutations (MVP §7 L572); restore/DR includes independent authority/fencing evidence (ADMIN §9.4 L318; COV §2 L54).

[ARCH] Promotion never accepts an unauthenticated takeover (ADMIN §9.4 L320). An operator's statement that the old cluster is lost does not fence a partitioned old cluster that is still running, so operator attestation alone is never evidence (aligned with SEAM-06 §3.17 and OD-LK-22; this document's earlier `OperatorAttestedLoss` variant is withdrawn).

```rust
// crates/nv-stx-backup/src/restore.rs   [PROPOSED; refines SEAM-06 OldAuthorityFenceEvidence, OD-LK-22]
pub enum OldAuthorityFenceEvidence {
    /// The old cluster acknowledged that the namespace is fenced at `fenced_epoch` and will accept
    /// no further mutations; signed by its storage service identity.
    OldClusterAcknowledgedFence { source_cluster: ClusterId, namespace: NamespaceId,
                                  fenced_epoch: u64, ack_signature: Vec<u8>, at_tso: u64 },
    /// An independent authority positively fenced the old members: nv-stx-verifier revoked their
    /// admission and service credentials, and every bounded lease they held (key leases, MD broker
    /// and snapshot leases) has passed its expiry deadline.
    IndependentFencingAction { source_cluster: ClusterId, namespace: NamespaceId,
                               revoked_members: Vec<NodeId>, verifier_revocation_ref: AuditRef,
                               max_lease_expiry_tso_ms: u64, highest_known_epoch: u64 },
    /// Out-of-band evidence that every old member is powered off or isolated, recorded by an
    /// independent authority (for example a BMC power-state record), not by the requester.
    OutOfBandIsolation { source_cluster: ClusterId, namespace: NamespaceId,
                         members: Vec<NodeId>, evidence_ref: AuditRef, recorded_by: PrincipalId },
}
```

| Rule | Tag |
|---|---|
| Evidence is recorded (`FenceEvidenceId`, MD `0xB0` kind `0x0A`) and audited before promotion step 1 | [PROPOSED] |
| Accepted kinds are the three above; operator attestation alone is rejected with `BAK_FENCE_EVIDENCE_REQUIRED`; the final list is decided with SEAM-06 OD-LK-22 (OD-BAK-19) | [ARCH] fence the old authority (MVP §7 L572); independent authority/fencing evidence (ADMIN §9.4 L318); [PROPOSED] kinds |
| Recording `IndependentFencingAction` or `OutOfBandIsolation` also requires approval by a principal holding the security-administrator role who is not the restore requester | [PROPOSED] realising [ARCH] no requester self-approval (MVP §3 L169) |
| The new epoch exceeds every epoch named in the evidence | [PROPOSED] |
| The DR target namespace is registered with the same `NamespaceId` on the target deployment in `Unavailable` (no endpoint) until promotion | [PROPOSED]; SEAM-02 §3.15 has this registration and `Unavailable → Restoring` (OD-BAK-13 resolved) |
| When the old cluster returns, an operator applies the SEAM-02 §3.15 DR-fence transition to its namespace through that cluster's management API. This sets `Suspended` with `suspension_reason = dr_fenced` and LK `fence_state = fenced{successor_ref}` (SEAM-06 §3.17). `reactivate` and restore promotion are refused while the reason is `dr_fenced`, and the namespace leaves it only as SEAM-02 OD-DM-21 allows (default: only through `delete`; fail-back is OD-DM-21 (b)), so it never resumes as authority. The console marks nothing (SEAM-23 §3.15.2) | [ARCH] returning nodes quarantined until reconciled (MVP §17 L1208); no second writer authority without a global quorum (MVP §7 L572); [PROPOSED] mechanism |

#### 3.15.4 Protection reconciliation

[ARCH] Restore under a conservative protective hold whenever the latest authoritative protection state is uncertain, and prohibit expiry/GC/destructive administration until reconciliation proves the applicable protection; an earlier snapshot alone cannot justify removing a later hold (MVP §14 L1013).

| Evidence available | Outcome | Tag |
|---|---|---|
| `Rollback` on the same cluster: live namespace protection state is authoritative | Per version, protection = the more protective of restored and live; `Reconciled` | [PROPOSED] |
| Sync protection ledger reachable and the old authority fenced (§3.15.3): ledger entries after the checkpoint watermark replayed in `ledger_seq` order | `Reconciled`; a hold naming a version absent from the checkpoint becomes a `ProtectionObligation` record reported to the operator | [ARCH] ledger (MVP §14 L1013); [PROPOSED] replay |
| Otherwise | `Uncertain`: LK protective hold on every restored version; destructive paths denied | [ARCH] (MVP §14 L1013) |
| Later operator evidence (`POST N/restores/{id}/reconcile-protection`) | May add holds or extend retention; never removes or shortens one | [ARCH] (MVP §14 L1013) |

### 3.16 Namespace export/import and the destination admission/import boundary

[ARCH] A changed namespace trust class requires a new namespace and operator-directed authorised export/import (MVP §4 L339, L347); preserve immutable namespace/profile identity; the destination uses new approved keys, applies its own access/retention policy to the operator-selected copied data, preserves source retention obligations and supplies independent destination recovery; define the destination admission/import boundary now; no automatic conversion, historical-provider compatibility or cutover manager (MVP §4 L347). [ARCH] Read raw source records when no source transforms are selected, otherwise decode with the source's providers; the destination encrypts under its own profile; no native cross-namespace COPY and no shared chunks/keys (CONF §15.3 L633-L635). [ARCH] Namespace exports never contain a different namespace's database snapshot or data (MVP §14 L1005).

Export package (`NXBK` kinds 10-12, root `<bucket>/<prefix>/nvstx-exp/v1/<export_id>/`) [PROPOSED]:

| Object | Content |
|---|---|
| `export` (kind 10) | `ExportHeader{export_id, source tenant/namespace, source profile and trust_class, source checkpoint (seq, barrier) or live snapshot ts, scope, content_mode = Logical, export_encryption, writer identity}` |
| `obj/<n:016x>.xo` (kind 11) | Logical objects: `{bucket_name, key, version_id, size, sha256, content_type, user metadata, tags, selected rich metadata, acl_descriptor_export (informational), retention_info (informational)}` + decoded payload frames |
| `manifest` (kind 12) | Object list digests, counts, Merkle root, signed by the CP-005 identity |

| Rule | Tag |
|---|---|
| Export content is logical (decoded) data; encoded records, key envelopes and RecordIds never appear in an export, so no source key or chunk reference can reach the destination | [ARCH] no shared chunks/keys (CONF §15.3 L633); [PROPOSED] form |
| Export reads under a snapshot lease of kind `Export` and only inside the source namespace scope | [ARCH] scoped logical records (MVP §6 L434); [PROPOSED] lease kind `Export` (SEAM-03 §3.14, §3.21) |
| A foreign export or restore request fails without leaking names or content; an export contains no foreign records and restoring one namespace cannot overwrite another | [ARCH] (MKT §17 L756; CPD §3 L123) |
| Baseline `export_encryption` is explicit `None` over TLS to the grant; recipient-encrypted exports are reserved for the confidential layer (API-C08) | [ARCH] confidential export needs protected destination/recipient admission (COV §9 L226; CONF §15.3 L637); [PROPOSED] baseline (OD-BAK-15) |
| Copy does not transfer version/ACL, multipart or backup history automatically; the operator selects versions/metadata | [ARCH] (MVP §10 L657; MVP §4 L347) |

`ImportAdmission` (kernel of the destination namespace) [PROPOSED; boundary ARCH MVP §4 L347]:

| # | Check | Code |
|---|---|---|
| I1 | Destination namespace exists, `Active`, created with its own immutable profile; it is never the source namespace (restore is the same-namespace path) | `BAK_IMPORT_NOT_ADMITTED` |
| I2 | Export manifest signature verifies under an operator-supplied source anchor | `BAK_REPOSITORY_INTEGRITY` |
| I3 | Trust-class transition: baseline → baseline allowed; baseline → confidential: confidential admission checks are reserved fields for CONF (C2/C6) and the baseline rejects with `unsupported_feature`; confidential → baseline rejected by the baseline policy (OD-BAK-24) | `BAK_TRUST_CLASS_MISMATCH`. [ARCH] no automatic downgrade or post-cutover rollback into an ordinary namespace (CONF §14 C6 L589; CONF §15.3 L635); any trust-class transition is an operator-directed import into a new namespace (MVP §4 L347); [PROPOSED] refusing the operator-directed confidential → baseline import in the baseline |
| I4 | Operator authorization for the import route on the destination (`mgmt:namespaces.imports.create`) and for the export route on the source (`mgmt:namespaces.backups.export`) were both granted (SEAM-14 §3.9 `ActionId`s generated from the SEAM-17 §3.20 operations); administrative rights over two namespaces alone create no sharing | [ARCH] (MVP §6 L450) |
| I5 | Destination bucket mapping chosen by the operator; destination bucket encryption, ACL and retention policy apply; imported objects get new IDs and generations | [ARCH] (MVP §4 L347) |
| I6 | Every object enters IO `PublishImport` with the same final gates as a PUT | [ARCH] (MVP §9 L599; MKT L237) |
| I7 | Destination quota reserved (SEAM-21) | `ADM_*` |
| I8 | Source retention and holds are unchanged by export; no automatic source deletion | [ARCH] (MVP §4 L347; CONF §15.3 L635) |

### 3.17 Infrastructure recovery material and control-state restore

| Rule | Tag |
|---|---|
| A whole shared-database snapshot is infrastructure recovery material, never supplied to a tenant as its backup, stays privileged and subject to every contained namespace's retained obligations; its encryption setting is reported explicitly | [ARCH] (MVP §6 L434; MVP §14 L1001) |
| Qualifying the supported transactional TiKV backup/restore path is part of the backup gate; metadata replicas are restored only through the database's supported recovery process | [ARCH] (MVP §14 L1007; MVP §17 L1203); exact tool and procedure: qualify in M0 against the pinned TiKV/PD release |
| `POST /v1/recovery/control-state` (shape SEAM-17) restores control state only when normal quorum or deployment state is lost; it is never a way to restore one customer | [ARCH] bounded `/v1/recovery` restores qualified control/KMS state with independent recovery identity and never bypasses retention/fencing (ADMIN §9.4 L320; MVP §15 L1029); restoring one namespace never rewinds neighbours (ADMIN §9.4 L318); [PROPOSED] sub-route name and semantics |
| After a control-state restore, every namespace in the deployment gets `protection_state = uncertain` and an epoch advance before writes resume; each namespace may then roll forward from its own repository through §3.14 | [PROPOSED] realising [ARCH] (MVP §14 L1013) |
| KMS state-store backup and recovery is SEAM-22 and must succeed without S3, the storage TiKV/PD or the console | [ARCH] (MVP §10 L678) |

### 3.18 Backup API semantics (routes owned by SEAM-17)

[ARCH] Resources `N/backup-policies`, destination references, `N/backups` list/create/detail, checkpoint/inventory/status/verify/export operations and controlled schedule/pause; `N/restores` create/list/detail with source checkpoint, destination stage and scope, plan/validate/start/status and authorized promotion/abort, independent authority/fencing evidence (ADMIN §9.4 L317-L318); all inherit scope, pagination, revision, idempotency, asynchronous-operation and audit rules (ADMIN §9 L269; ADMIN §3 L100-L101). `N = /v1/namespaces/{namespace_id}`.

#### 3.18.1 `N/backup-policies`

[PROPOSED] Each route's authority is the SEAM-14 §3.9 `ActionId` `mgmt:` + the route's SEAM-17 `OperationName`. SEAM-17 `xtask codegen` generates it from the route registry (`ActionSelector::Fixed`, SEAM-17 §3.2), and it is never hand-written. Path parameters are dropped, and multi-word segments keep SEAM-17's underscores (SEAM-14 OD-AUZ-09). The IDs this seam relies on mirror the SEAM-17 §3.20 operation names: `mgmt:namespaces.backup_policies.{list,get,create,update,delete,pause,resume,status}`, `mgmt:namespaces.backups.{list,get,create,verify,inventory,export}`, `mgmt:namespaces.restores.{list,get,create,validate,start,promote,abort,reconcile_protection,fence_evidence}` and `mgmt:namespaces.imports.{list,get,create}`. The generated `actions.v1.json` is final. Every privilege split this seam needs is a separate route, and therefore a separate generated action; this seam requests no action without a route. `mgmt:namespaces.restores.promote` and `mgmt:namespaces.restores.fence_evidence` carry `separation_of_duties = true`: the approver differs from the restore requester (§3.15.3). `namespace.security-admin` holds both of them, and `namespace.backup-admin` holds neither (SEAM-14 §3.9). Pausing a `required` policy uses the ordinary `mgmt:namespaces.backup_policies.pause` action, and the request must carry a non-empty `reason` (row below).

| Operation | Semantics | Authority (SEAM-14 `ActionId`) |
|---|---|---|
| `GET` list / `GET {id}` | Policy plus effective state | `mgmt:namespaces.backup_policies.list` / `.get` |
| `POST` | Validates destination profile, grant, qualification, encryption selection; allocates `RepositoryId`; writes the repository descriptor (operation) | `mgmt:namespaces.backup_policies.create` |
| `PATCH {id}` (`If-Match`) | New generation; changing destination or encryption starts a new repository and a `Full` | `mgmt:namespaces.backup_policies.update` |
| `DELETE {id}` | Refused for `required` policies (`BAK_POLICY_REQUIRED`); releases pins; key dependencies stay until thinning (§3.12.1) | `mgmt:namespaces.backup_policies.delete` |
| `POST {id}/pause`, `/resume` | Pause keeps pins and reports growing lag (§3.5.3). The pause body carries `reason` (string), which must be non-empty when the policy is `required`; otherwise the request fails with SEAM-17 `MGT_FIELD_INVALID` (kind `validation_failed`, with a `field_errors[]` entry for `reason`). `bak.policy.paused` records the required flag and the reason | `mgmt:namespaces.backup_policies.pause` / `.resume` |
| `GET {id}/status` | `{rpo_lag_s, source_watermark, destination_watermark, last_accepted{seq, barrier_ts, manifest_digest}, open_attempt, pending_events, pending_bytes, pinned_bytes, protection_rpo, last_error, sync_scope, destination_health}` | `mgmt:namespaces.backup_policies.status` |

#### 3.18.2 `N/backups` (accepted, open, rejected checkpoints)

| Operation | Semantics |
|---|---|
| `GET` list | Checkpoints by `policy`, `state`, `seq` range; cursor = SEAM-02 management cursor |
| `GET {checkpoint_id}` | Manifest summary: barrier, kind, sizes, schema IDs, key dependencies (versions only), extension state summary, encryption mode, seal status |
| `POST` (on-demand) | Requests a checkpoint now (`202` + operation); refused when paused; completion only on acceptance |
| `POST {id}/verify` | Repository verification job: re-reads every object of the chain, recomputes digests and Merkle roots; optional `trial_restore = true` stages into a disposable restore that is then aborted |
| `GET {id}/inventory` | Paged inventory (record counts and bytes per bucket; object names only to principals authorized for them) |
| `POST {id}/export` | Starts an export (§3.16) |

#### 3.18.3 `N/restores`

| Operation | Semantics |
|---|---|
| `POST` | Creates `Planning`; body: source, `target_mode`, `scope`, `trust_anchor`; returns restore handle and operation |
| `GET` / `GET {id}` | State, plan summary, dependencies, progress bytes/records, protection outcome |
| `POST {id}/validate` | `Planned → Validated` |
| `POST {id}/start` | `Validated → Staging` (`mgmt:namespaces.restores.start`) |
| `POST {id}/promote` | `Verified → Promoting` (`mgmt:namespaces.restores.promote`; DR adds `fence_evidence_id`; `Rollback` may add `acknowledge_post_checkpoint_loss`) |
| `POST {id}/abort` | Allowed before `Promoting` |
| `POST {id}/reconcile-protection` | Adds protection only (§3.15.4) |

Not in ADMIN, registered by SEAM-17 §3.20 with these names (OD-BAK-16 resolved): `N/imports` (`POST`, `GET` list and item; destination side, §3.16) and `POST N/restores/{restore_id}/fence-evidence` (`mgmt:namespaces.restores.fence_evidence`).

`nv-stxctl` verbs (generated from `x-nv-stxctl`, SEAM-17 §3.24) [PROPOSED]: `backup policy list|show|create|update|delete|pause|resume|status`, `backup list|show|run|verify|inventory|export`, `backup restore create|show|validate|start|promote|abort|reconcile|evidence`, `backup import create|show`.

Example status body [PROPOSED] (IDs in SEAM-02 lowercase text form; generations, sequence numbers and TSO values are u64 fields, so they travel as decimal strings with the `x-nv-stx-exact-number` descriptor, as SEAM-02 §3.8 does for generations) [ARCH] exact-number rule (PCFG §2 L50):

```json
{
  "policy_id": "bp_01j…", "generation": "4", "state": "active", "mode": {"continuous": {"checkpoint_interval_ms": 2000}},
  "sync_scope": "protection-only", "protection_rpo": "zero",
  "rpo_lag_s": 3.1, "source_watermark_tso": "451230981234567168", "destination_watermark_tso": "451230980421234688",
  "last_accepted": {"seq": "81234", "barrier_ts": "451230980421234688", "manifest_sha256": "…", "sealed": true},
  "pending_events": 412, "pending_bytes": 73400320, "pinned_bytes": 912261120,
  "backup_encryption": {"mode": "none"}, "destination_health": "ok", "last_error": null
}
```

### 3.19 Audit and telemetry

[ARCH] Backup checkpoints are recorded in the namespace's security audit (MVP §16 L1091); backup RPO is a required metric (MVP §16 L1093); backup/export traffic is an external traffic class with a purpose dimension (MVP §16 L1119-L1121). Kinds in SEAM-18 range `0x0009xxxx` [PROPOSED names beyond those SEAM-18 lists]:

| Kind | Mandatory details |
|---|---|
| `bak.policy.created`, `.changed`, `.deleted`, `.paused`, `.resumed` | policy, generation, actor, old/new digest, required flag; `.paused` also records the request `reason` (§3.18.1) |
| `bak.destination.granted`, `.revoked` | egress grant, destination kind, qualification ref |
| `bak.checkpoint.accepted` | seq, kind, barrier_ts, vector digest, manifest digest, bytes, lag at acceptance |
| `bak.checkpoint.rejected`, `.abandoned` | seq, attempt, code |
| `bak.lag.threshold_crossed` | policy, lag, action (alert/throttle) |
| `bak.sync.receipt_timeout` | policy, partition/order range or ledger_seq |
| `bak.restore.created`, `.validated`, `.staged`, `.verified`, `.promoted`, `.aborted`, `.failed`, `.protection_reconciled` | restore_id, source seq, mode, actor, protection outcome |
| `bak.dr.fence_evidence_recorded`, `bak.dr.promoted` | evidence kind (`old_cluster_ack`, `independent_fencing`, `out_of_band_isolation`), approving principal, old cluster, highest known epoch, new epoch |
| `bak.export.*`, `bak.import.*` | export/import IDs, scope digest, counts, trust classes |
| `bak.verify.completed` | checkpoint, result, mismatches |
| `bak.continuity.checked`, `bak.continuity.broken` | namespace, policy, rebuild/recovery-plan ref, failed check (BC1-BC6), action taken (§3.21) |

[PROPOSED] Every `bak.*` kind is an unsampled A1 namespace audit kind (SEAM-18 §3.6 range `0x0009xxxx`, INV-TEL-03); none is ever sampled or dropped [ARCH] required security audit never silently disappears (MVP §16 L1195). Ledger progress is not an audit kind: each protection change is already audited by its owner (SEAM-06), and ledger appends are the metric `nvstx_backup_ledger_appends_total{policy}` plus P1 logs.

Metrics [PROPOSED beyond the registered RPO gauge]: `nvstx_backup_pending_bytes`, `nvstx_backup_ledger_appends_total`, `nvstx_backup_pinned_bytes`, `nvstx_backup_checkpoint_seconds` (histogram), `nvstx_backup_checkpoints_total{outcome}`, `nvstx_backup_destination_errors_total{class}`, `nvstx_backup_sync_receipt_seconds` (histogram), `nvstx_backup_restore_bytes_total`, `nvstx_backup_restore_state` (subsystem token `backup`, SEAM-18 §3.11). Transfers carry traffic class `external backup/export` with purpose `Backup` or `Export` (SEAM-09 `TransferPurpose`).

### 3.20 Defaults and limits (all [PROPOSED]; numbers are engineering proposals, not benchmarks, per MVP §1)

| Parameter | Default | Bound |
|---|---|---|
| Policies per namespace | - | ≤ 4 |
| Scheduled interval | 3,600 s | 300 s - 7 d |
| Continuous checkpoint interval | 2,000 ms | 500 ms - 60 s |
| Segment target / maximum size | 8 MiB / 64 MiB | max 65,536 events per segment |
| Snapshot part / inventory part | 64 MiB / 1,000,000 entries | - |
| Sync group-commit window | 2 ms | 0-10 ms |
| Sync / ledger receipt deadline | 5 s | 0.5 s - 30 s |
| Builder lease TTL / renew | 30 s / 10 s | - |
| Restore promotion batch | 256 keys per transaction | SEAM-03 bound |
| Concurrent restores per namespace | 1 | 1 |
| Repository minimum retention | 7 days | ≥ 1 day |
| Verify cadence | 24 h | ≥ 1 h |
| Lag alert | 30 s | ≥ 1 s |

### 3.21 Backup continuity after rebuild and replacement

[ARCH] After a node or card failure, the replacement is enrolled and admitted, metadata replicas are restored through the database's supported recovery process, data is rebuilt and verified, and a final scrub confirms expected protection/quorum **and backup continuity** before the replacement returns to normal allocation (MVP §17 L1201-L1206). [ARCH] The kernel fences replaced identities and commits new generations before old data is reclaimed; restore/admit the required provider set and resume fenced jobs on eligible workers (MVP §17 L1199). [ARCH] A returning old node stays quarantined until membership and storage generations are reconciled (MVP §17 L1208).

[PROPOSED] Continuity check `kernel::protection::recovery::backup_continuity(namespace) -> ContinuityReport`, run by the CP-016 rebuild plan's final step for every namespace with records on the replaced node, and exposed in the `S/recovery-plans` status (ADMIN §9.4 L319):

| # | Check | Pass condition | On failure |
|---|---|---|---|
| BC1 | Mandatory outbox consumer | `bak:<policy_id>` still registered as mandatory for every `Active` or `Paused` policy, acknowledged frontier ≤ every partition head, no `MD_FEED_GAP` | Policy forced to a new `Full`; status `continuity = broken{reason}`; replacement still returns (backup is not a data-path dependency) but the gap is reported and audited `bak.continuity.broken` |
| BC2 | Open attempt | If `BackupState.open` exists, its snapshot lease is `Active`, or it was abandoned explicitly with `Checkpoint{state: Abandoned}`; never silently continued from a newer snapshot | Abandon now, report |
| BC3 | Reclaim floor | No record retired by the rebuild (CP-017 after CP-016) has `retiring_since_ts` above `reclaim_floor(namespace)` | Integrity alarm; rebuild reclamation paused for the namespace until resolved |
| BC4 | Record identity | Rebuild relocated records without changing `RecordId` or stored bytes (SEAM-04), so repository `rec/` objects stay valid | Policy forced to a new `Full` |
| BC5 | Builder | The CP-005 builder lease was re-acquired by an admitted CP-005 instance (`builder_fence` + 1) on a surviving or replacement card | Status `continuity = builder_missing`; lag grows and is exposed (CPD §3 L123) |
| BC6 | Next acceptance | At least one checkpoint is accepted after the rebuild generation within `2 × checkpoint interval` (scheduled) or `30 s` (continuous) | Status `continuity = pending` until it is |

[PROPOSED] Rebuild never deletes, rewrites or re-signs repository objects; a returning old card's CP-005 instance is fenced by `builder_fence` and its stale proposals fail A1.

## 4 Invariants

| ID | Invariant | Tag | Test |
|---|---|---|---|
| INV-BAK-01 | Only the kernel marks a checkpoint accepted, and only after checks A1-A13 pass in one namespace-scoped transaction; no provider message, notification or receipt alone makes a recovery point | [ARCH] kernel acceptance, no receipt as proof (MVP §14 L997; MVP §20 L1436); [PROPOSED] checks A1-A13 and the single transaction | CT-BAK-05 |
| INV-BAK-02 | No checkpoint is accepted while the policy is paused, the snapshot lease is fenced or the provider fence is stale; a failed or lost CP-005 never advances `accepted` | [ARCH] pause, expired snapshot and provider failure rules (MVP §18 L1331; ADMIN §9.4 L317; MVP §6 L405); [PROPOSED] `builder_fence` | CT-BAK-06, CT-BAK-07 |
| INV-BAK-03 | Accepted segments cover each partition contiguously from the previous accepted vector to the new barrier vector, and barriers strictly dominate their predecessors | [PROPOSED] realising [ARCH] verified barrier across partitions (MVP §14 L1007) | CT-BAK-08 |
| INV-BAK-04 | The outbox consumer frontier of a policy never moves past its accepted vector | [PROPOSED] realising [ARCH] (MVP §14 L1007) | CT-BAK-09 |
| INV-BAK-05 | A record is reclaimed only if `retiring_since_ts ≤ reclaim_floor(namespace)`; snapshot leases of open attempts are never released before acceptance or abandonment | [ARCH] never discard what an unfinished checkpoint needs (MVP §14 L1007; MVP §6 L403-L405); [PROPOSED] reclaim-floor rule | CT-BAK-10 |
| INV-BAK-06 | Required backup protection is never dropped to free space and cannot be disabled by a bucket owner | [ARCH] (MVP §6 L405; MVP §1 L24) | CT-BAK-11 |
| INV-BAK-07 | A repository, its objects, its grant credential and its manifests belong to exactly one namespace; no repository object references another namespace's data | [ARCH] (MVP §14 L1001-L1003) | CT-BAK-12 |
| INV-BAK-08 | Backups copy stored record bytes verbatim; an encrypted source is never decrypted for backup, and `backup_encryption = None` is persisted and reported explicitly | [ARCH] `none` never decrypts an encrypted source; explicit `none` (MVP §14 L1001; MVP §4 L339); [PROPOSED] verbatim copy | CT-BAK-13 |
| INV-BAK-09 | Manifests carry format versions, namespace/security-domain context, trust class, schema IDs, extension state, key dependencies and backup encryption; unknown required formats or capabilities are rejected, never read as `none` | [ARCH] (MVP §4 L339; CONF §1.2 L46; MKT §16 L718) | CT-BAK-14 |
| INV-BAK-10 | No unwrapped key, KMS root or secret value is ever written to a repository or export | [ARCH] (ADMIN §9.4 L315; ADMIN §9.2 L284) | CT-BAK-15 |
| INV-BAK-11 | With `sync_scope = All`, a write is acknowledged only after a verified destination receipt for its sync segment; with `sync_scope ≥ ProtectionOnly`, a protection change is acknowledged only after its ledger receipt | [ARCH] (MVP §14 L1009, L1013) | CT-BAK-16, CT-BAK-17 |
| INV-BAK-12 | Restore writes only into the staging domain of its `restore_id` until promotion; no other namespace's keys are read or written and the shared database is never rewound | [ARCH] (MVP §14 L1011) | CT-BAK-20 |
| INV-BAK-13 | Promotion advances the namespace epoch, issues a new token-key and access generation, and recovery-blocks restored workflow locks before writes are re-enabled | [ARCH] epoch advanced before writes, new access/fencing generation, unresolved locks stay blocked (MVP §14 L1013; MVP §6 L466); [PROPOSED] the new lock-token key generation (SEAM-06 §3.17 step 5) | CT-BAK-22 |
| INV-BAK-14 | Restore never shortens retention, restarts a retention timer, removes a hold, or deletes a live protected version (including in `Rollback`) | [ARCH] (MVP §7 L556; MVP §14 L1013) | CT-BAK-23 |
| INV-BAK-15 | When protection state cannot be proven, the restored namespace is under protective hold and every destructive path is denied until reconciliation, which can only add protection | [ARCH] (MVP §14 L1013) | CT-BAK-24 |
| INV-BAK-16 | DR promotion requires recorded old-authority fence evidence of a kind accepted by §3.15.3 (never operator attestation alone) and the new epoch exceeds every epoch it names; the backup cluster never grants writer ownership before promotion | [ARCH] fence old authority, advance epoch, backup cluster is not a lock authority (MVP §7 L572; ADMIN §9.4 L318, L320); [PROPOSED] evidence record | CT-BAK-26 |
| INV-BAK-17 | Restored bindings start `Suspended(restored)` and run only after current admission and revocation floors pass; missing plugins are reported, never substituted | [ARCH] (MVP §14 L999; CPD L265) | CT-BAK-27 |
| INV-BAK-18 | Restore never reactivates old credentials, sessions, lock tokens or writer ownership | [ARCH] (MVP §6 L466; MVP §18 L1300) | CT-BAK-22 |
| INV-BAK-19 | A restore or import is refused when trust class or profile identity does not match the admitted transition; the baseline refuses confidential → baseline | [ARCH] trust class immutable and bound into backup manifests (CONF §1.2 L46); no automatic downgrade or post-cutover rollback (CONF §14 C6 L589; CONF §15.3 L635); [PROPOSED] refusing every operator-directed confidential → baseline import in the baseline (OD-BAK-24) | CT-BAK-30 |
| INV-BAK-20 | An export contains only the source namespace's authorized logical content and never encoded records, key envelopes or RecordIds | [ARCH] no foreign data, no shared chunks/keys (MVP §14 L1005; CONF §15.3 L633); [PROPOSED] logical form | CT-BAK-29 |
| INV-BAK-21 | A whole shared-database snapshot is never delivered through `N/backups`, `N/restores` or an export | [ARCH] (MVP §6 L434; ADMIN §9.4 L318) | CT-BAK-31 |
| INV-BAK-22 | Repository objects are immutable after their first successful write; a retry writes identical bytes or fails | [PROPOSED] realising [ARCH] (CPD §3 L123) | CT-BAK-03 |
| INV-BAK-23 | Lag is computed from committed timestamps, exposed per policy and drives the configured alert or throttle action | [ARCH] expose lag, alert or throttle (MVP §14 L1009; MVP §16 L1093); [PROPOSED] committed-timestamp definition | CT-BAK-18 |
| INV-BAK-24 | A restore is possible from the repository, the operator-supplied trust anchor and recoverable KMS state without the original BlueField card | [ARCH] restore without the original card (MVP §14 L1011; MVP §17 L1202); [PROPOSED] the operator-supplied trust anchor | CT-BAK-34 |
| INV-BAK-25 | A replaced or rebuilt node returns to normal allocation only after the backup continuity check of §3.21 has run for every affected namespace; a broken chain is reported and forces a new `Full`, never hidden | [ARCH] confirm backup continuity (MVP §17 L1206); [PROPOSED] checks BC1-BC6 | CT-BAK-41 |
| INV-BAK-26 | Backup and restore preserve namespace ownership, retention dates, holds, lock-policy records with their generations and the key envelopes protected versions need | [ARCH] (MVP §7 L556) | CT-BAK-42 |
| INV-BAK-27 | Every repository object's `NXBK` header names exactly one source tenant and namespace, and every BAK ID prefix is unique in the SEAM-02 registry | [PROPOSED] realising [ARCH] namespace-owned backup segments (MVP §14 L1001) | CT-BAK-01, CT-BAK-43 |
| INV-BAK-28 | Every key version listed by a checkpoint whose manifest is still held in its repository has an MD `0xB0` kind `0x0B` `BackupKeyDependency` entry, written in that checkpoint's A-commit transaction and removed only when a kernel-verified `RepositoryGcReport` shows that thinning removed every retained manifest that lists it, never by an operator or administrator approval (SEAM-22 §3.20 guard 3); while one exists the kernel issues no `KeyRetentionClearance` for that `KeyRef` | [ARCH] retain key versions while backups depend on them (MVP §10 L645, L680); [PROPOSED] the MD index (§3.12.1) | CT-BAK-45 |
| INV-BAK-29 | Restore keeps every record's source `RecordId` and stored bytes, so a restored encrypted record passes the SEAM-04 header, trailer and AEAD checks unchanged; a RecordId live with other bytes stops the restore | [ARCH] chunk identity authenticated as associated data (MVP §10 L639); [PROPOSED] RecordId preservation (OD-BAK-10 (b)) | CT-BAK-44 |

## 5 Versioning and compatibility

| Item | Rule | Tag |
|---|---|---|
| Contract family | `nv-stx.recovery.v1`; minor versions add optional messages/fields; a CP-005 release declares `(major, minor)` and the host rejects an unsupported major or a minor below the required minimum | [ARCH] unknown required ⇒ reject (MVP §4 L333); [PROPOSED] numbers |
| `NXBK` container | `format_major` change = new repository prefix (`v2/`); readers reject unknown majors; minors add TLVs or optional proto fields only; `required_caps` signal must-understand additions | [ARCH] (MVP §4 L339); [PROPOSED] |
| Manifest proto | Field numbers never reused; no `map` fields (deterministic encoding, as SEAM-03 §3.5) | [PROPOSED] |
| Reading old backups | A release reads every `NXBK` major it ever wrote for at least the supported release window; persistent-format round trips and backup/restore compatibility are acceptance criteria | [ARCH] (MVP §18 L1325; MVP §4 L349); window [PROPOSED] |
| Plugin and provider state | Compatibility of saved plugin state with a changed plugin is the operator's responsibility under the Section 20 warning; restore reports incompatibility, never converts | [ARCH] (MVP §14 L999; MVP §20 L1452-L1456) |
| Embedded record bytes | MD values and PF records inside a repository keep their own format/schema versions; restore validates them with the current readers (V4) | [ARCH] (MVP §4 L339) |
| Outbox partitions | `outbox_partitions` is recorded in every manifest; a restore recreates the namespace with the same `P` | [PROPOSED] |
| Schema files | `schemas/formats/bak/*` and `schemas/rpc/bak/*` carry `x-nv-stx-seam = "SEAM-24"` and `x-nv-stx-seam-version`; golden repository fixtures must decode byte-identically across releases | [PROPOSED] |
| Migration | No in-place repository conversion; a new major starts a new repository with a `Full` | [ARCH] no historical compatibility machinery (MVP §23 L1690) and no compatibility guarantee across plugin changes (MVP §20 L1452); [PROPOSED] |

## 6 Failure semantics

### 6.1 Error codes (domain `0x18`, fragment `schemas/errors/bak.v1.toml`)

The first two are already classified by SEAM-20 §3.6; the rest are proposed here for SEAM-20's final classification [PROPOSED].

| Code | Kind | Retry | Meaning |
|---|---|---|---|
| `BAK_CHECKPOINT_NOT_DURABLE` | `outcome_unknown` | `reconcile` | Manifest readback missing or mismatched |
| `BAK_DESTINATION_UNAVAILABLE` | `dependency_unavailable` | `backoff` | Destination unreachable or erroring; lag exposed |
| `BAK_PROPOSAL_FENCED` | `fenced` | `refresh` | Stale builder fence or provider session |
| `BAK_PROPOSAL_STALE` | `stale_generation` | `refresh` | Policy/profile generation, ticket or encryption mismatch |
| `BAK_SNAPSHOT_FENCED` | `fenced` | `refresh` | Snapshot lease expired; attempt must restart with a new barrier |
| `BAK_SCOPE_MISMATCH` | `permission_denied` | `no` | Namespace/repository mismatch (uniform, no disclosure) |
| `BAK_BARRIER_INVALID` | `integrity_failure` | `no` | Barrier not issued for this ticket or not dominating |
| `BAK_PROPOSAL_GAP` | `integrity_failure` | `no` | Segment/inventory coverage gap or overlap |
| `BAK_CHAIN_BROKEN` | `integrity_failure` | `no` | Manifest hash chain mismatch |
| `BAK_RECEIPT_INVALID` | `integrity_failure` | `no` | Receipt MAC, durability class or digest invalid |
| `BAK_PROTECTION_INCOMPLETE` | `state_conflict` | `refresh` | Protection watermark or ledger frontier behind the barrier |
| `BAK_POLICY_PAUSED` | `state_conflict` | `after_change` | Policy paused |
| `BAK_POLICY_REQUIRED` | `state_conflict` | `no` | Required backup cannot be deleted or disabled here |
| `BAK_RPO_LAG_EXCEEDED` | - | - | Retired: the lag throttle is a SEAM-21 `ThrottleSignal` (`BackupLag`) and clients receive `ADM_THROTTLED` (S3 `503 SlowDown`); never returned |
| `BAK_SYNC_RECEIPT_TIMEOUT` | `outcome_unknown` | `reconcile` | Sync/ledger receipt missing; change committed locally, not acknowledged (effect `committed`) |
| `BAK_DESTINATION_NOT_QUALIFIED` | `unsupported_feature` | `after_change` | Third-party destination lacks a qualification record |
| `BAK_REPOSITORY_INTEGRITY` | `integrity_failure` | `no` | Signature, digest or Merkle verification failed at restore/verify/import |
| `BAK_SCHEMA_UNSUPPORTED` | `unsupported_feature` | `no` | Unknown required format, schema or capability |
| `BAK_TRUST_CLASS_MISMATCH` | `unsupported_feature` | `no` | Trust class or profile transition not admitted |
| `BAK_KEY_DEPENDENCY_UNAVAILABLE` | `key_unavailable` | `backoff` | A required key version is not available for the target |
| `BAK_TARGET_NOT_ADMITTED` | `permission_denied` | `after_change` | Restore target identities lack current admission |
| `BAK_FENCE_EVIDENCE_REQUIRED` | `precondition_required` | `no` | DR promotion without recorded evidence of an accepted kind (operator attestation alone is not one, §3.15.3) |
| `BAK_POST_CHECKPOINT_DATA` | `state_conflict` | `no` | `Rollback` would remove unprotected newer data without acknowledgement |
| `BAK_RESTORE_STATE_CONFLICT` | `state_conflict` | `no` | Illegal restore transition, or another restore is open |
| `BAK_IMPORT_NOT_ADMITTED` | `permission_denied` | `no` | Import admission I1/I4 failed |

### 6.2 Failure handling

| Failure | Behaviour | Tag |
|---|---|---|
| Destination down or slow | CP-005 retries with backoff inside the ticket deadline; no proposal; lag grows; alert/throttle per policy; outbox backpressure if the namespace budget fills | [ARCH] lag exposed, no false checkpoint (CPD §3 L123; MVP §14 L1009); bounded backlog under failed destinations (MVP §21 L1572) |
| CP-005 crash or card loss | Builder lease expires; a new instance takes the fence + 1, reads `BackupState.open`, resumes if the lease is still `Active` (repository writes are idempotent) or abandons and opens a new ticket | [ARCH] (CPD §3 L123); [PROPOSED] |
| Kernel rejects a proposal | Rejected record and audit; pins unchanged; CP-005 opens a new attempt | [PROPOSED] |
| Snapshot lease fenced | `BAK_SNAPSHOT_FENCED`; attempt abandoned; never continued from a newer snapshot | [ARCH] (MVP §6 L405) |
| KMS unavailable with `backup_encryption = Encrypted` | No new DEK wraps; checkpoints stall; lag exposed; unencrypted fallback forbidden | [ARCH] fail closed, never silently `none` (CPD L55) |
| Metadata quorum loss | No tickets, no acceptance; pins persist in TiKV | [ARCH] quorum loss is not a reason to fall back (MVP §12 L969) |
| Ambiguous acceptance (commit outcome unknown) | CP-005 re-reads `BackupState`; acceptance is idempotent by `(checkpoint_id, manifest_digest)` | [ARCH] reconcile by identity (MVP §9 L597) |
| Sync receipt timeout | `BAK_SYNC_RECEIPT_TIMEOUT` with effect `committed`; client reconciles by version | [ARCH] (MVP §9 L597) |
| Restore staging failure | `Failed`; staged data discarded in bounded batches; namespace unchanged | [ARCH] neighbours unchanged (MVP §6 L466) |
| Crash during promotion | Resume from the last committed batch; namespace stays `Restoring` (operations rejected) until completion | [PROPOSED] |
| Corrupt repository object | `BAK_REPOSITORY_INTEGRITY`; restore stops before promotion; `verify` reports the object | [ARCH] checksum verification before publish (MVP §14 L1011) |
| Missing plugin or revoked release at restore | Restore proceeds; bindings suspended; dependency list reported | [ARCH] (MVP §14 L999; MKT §17 L752) |

## 7 Security and isolation

| Rule | Tag |
|---|---|
| Every ticket, capability, receipt key and staging write is scoped to one namespace by the kernel; CP-005 never supplies a namespace selector | [ARCH] scope from verified authority (MVP §6 L387) |
| Restore handles are SEAM-02 scoped tokens (kind 4) and cannot be replayed in another namespace; failures disclose nothing; foreign backup/restore requests fail without leaking names or content | [ARCH] (MVP §6 L450; MVP §18 L1298; MKT §17 L756) |
| Backup segments and archives remain namespace-owned; deduplication references never cross namespaces, including inside a repository | [ARCH] (MVP §14 L1001) |
| Shared infrastructure snapshots stay privileged and cannot be delivered as a tenant backup | [ARCH] (MVP §14 L1001; MVP §6 L434) |
| `mgmt:namespaces.restores.promote` and `mgmt:namespaces.restores.fence_evidence` (`separation_of_duties = true`) are generated route actions held by `namespace.security-admin`, distinct from ordinary backup administration (`namespace.backup-admin`, SEAM-14 §3.9; §3.18.1). Pausing a `required` policy needs a recorded `reason`. Bucket owners hold no backup or restore action | [ARCH] scoped backup/restore administrator (COV §4 L105); [PROPOSED] action split |
| Destination credentials are write-only secret references, injected by the broker; CP-005 workers never see them in plaintext logs, events or diffs | [ARCH] (ADMIN §9.2 L284); SEAM-16 §3.24 |
| Backup without encryption claims no at-rest confidentiality at the destination; the status reports `none` | [ARCH] (MVP §10 L649) |
| An encrypted backup needs the namespace backup key (SEAM-15 purpose `backup-wrap`); restore on another cluster needs the KMS to recover that namespace's key versions; no cross-namespace key or root is created | [ARCH] (MVP §10 L667, L708, L742); [PROPOSED] purpose name |
| Plugin workers and nv-stx-lb never receive repository grants, `backup-wrap` leases or restore capabilities | [ARCH] ingress workers receive only keys their role needs; an LB-only instance must not acquire storage keys (MVP §10 L708), as enforced by SEAM-15 INV-KEY-09; [PROPOSED] grants and capabilities |
| Confidential namespaces: encrypted recovery data, independently recoverable keys and an independent freshness checkpoint are C-phase obligations; baseline fields are reserved, not implemented | [ARCH] (CONF §5 L172; CONF §5.6 L251; CONF §12 L427; CONF §15.2 L629) |

**Must never cross the seam:** another namespace's records, keys, repository objects or credentials; unwrapped DEKs, KMS roots or secret values into a repository, export, log or management response; a whole TiKV snapshot into a tenant backup; old credentials, lock tokens or writer ownership out of a restore; plaintext of an encrypted source because backup selected `none`.

## 8 Performance and resource budgets

| Item | Statement | Tag |
|---|---|---|
| RPO | Measured RPO ≤ 5 s for the asynchronous production profile under its qualified workload | [ARCH] (MVP §14 L1009) |
| RTO | Recorded from full restore exercises at representative capacity; real devices and representative unique data | [ARCH] (MVP §14 L1011; MVP §18 L1366) |
| Sync remote-commit | Adds at least one WAN round trip plus destination durable-write latency to each acknowledged write in the profile | [ARCH] cost stated (MVP §14 L1009) |
| Fairness | Backup traffic and CPU are budgeted with weighted fairness; quorum/audit/repair reserves protected | [ARCH] (MVP §6 L460) |
| Kernel overhead with no policy | Reclaim-floor check is a constant-time comparison; no outbox consumer, no lease, no KMS call | [PROPOSED] |
| Acceptance transaction | ≤ 8 MD keys written per acceptance, plus one `0xB0` kind `0x0B` entry per new or extended key version (§3.12.1); one acceptance per checkpoint interval per policy | [PROPOSED] |
| CP-005 process budget (dev card) | ≤ 512 MiB RSS, ≤ 2 cores at the default continuous interval; measured on fsp01 in DEV-3 and refit into the whole-stack presets (SEAM-19) | [PROPOSED] |
| Full snapshot rate | To be measured; it bounds the namespace size for which a `Full` completes inside the snapshot-lease maximum (OD-BAK-12) | [PROPOSED] |
| Accounting | Backup/export bytes counted once under the external class with purpose `Backup`/`Export`; never summed with other rollups | [ARCH] (MVP §16 L1121) |

## 9 Stage applicability

| Stage | Frozen / built / qualified | What fsp01 (single BF3 B3220) can prove | Needs more hardware | Source |
|---|---|---|---|---|
| **M0** | Freeze `nv-stx.recovery.v1`, `CheckpointProposal`, acceptance checks, `NXBK` v1 container, manifest v1, repository layout, receipt shape, `0xB0` record kinds, error/audit registrations, restore state machine, export header and `ImportAdmission` boundary; pin the nv-stx reference destination's transfer, authentication, retention and repository profile; qualify the barrier read's lock-resolution behaviour on the pinned TiKV/PD | Golden-fixture codecs built off card; a TiKV/PD snapshot-plus-partition-head barrier prototype on the card; a CP-005 footprint placeholder in the whole-stack fit (measured in DEV-3, §8) | Destination profile pinning against a second nv-stx cluster: fsp01 has one card, so the M0 pin is a paper decision until DEV-4 hardware exists | [ARCH] Section 4 extension contracts and initial versioned record/RPC/profile schemas, reviewed interface/schema ownership (MVP §21 L1570); M0 freezes (MVP §21 L1566); CP-005 transfer/authentication/retention/repository profile pinned in M0 (CPD §3 L121); destination/protocol/format scope (MVP §23 L1690); independent backup destination confirmed (MVP §23 L1682) |
| **DEV-0** | Zero-plugin core; CP-019 outbox, snapshot leases and the kernel reclaim-floor hook present with no policy (no-op); restart recovery does not depend on backup | That the empty host and raw S3 path make no backup, KMS or destination call; the XFS data disk is the host-exported NVMe-oF volume, which does not meet MVP §1 constraint 3 (MVP §1 L48), so nothing here is durability evidence | - | [ARCH] (MVP §21 L1560; PDE §7 L145); [PROPOSED] BAK content of the stage |
| **DEV-1** | PDK sessions, traces and fault hooks usable by CP-005 later; `nv-stxctl backup` shows `feature_not_installed` | Fault-injection plumbing; causal traces across storage ↔ provider process | - | [ARCH] (MVP §21 L1561; PDE §7 L146); [PROPOSED] BAK content of the stage |
| **DEV-2** | CP-007/CP-008 bindings, receipts, jobs and binding state exist; their records become manifest `extension_state` fixtures | Fixtures from real CP-007/CP-008 runs on the card | - | [ARCH] (MVP §21 L1562; PDE §7 L147); [PROPOSED] BAK content of the stage |
| **DEV-3** | CP-005 at M1 scope: scheduled `Full`/`Incremental`, acceptance, pins, seal, verify, export; single-node restore into staging with `Rollback`, epoch advance, protective hold and suspended bindings; `none` and `Encrypted` backups (colocated development KMS); all eight transform combinations with backup/restore | All protocol semantics on one card against a `DevelopmentLoopback` destination (the card's own S3 endpoint under a separate tenant) or an S3 endpoint on the fsp01 host via the SF link 192.168.98.1 (operator approval needed, OD-BAK-17); CP-005 killed mid-checkpoint; destination outage; snapshot-lease expiry; lag metric with the unsynchronized card clock (TSO differences only); runs with a `card-guard` heartbeat timeout that pull back only on a throttle signal (operator decision, 1 November 2026 (D25)); the NVMe-oF data disk is development-only (it does not meet MVP §1 L48 constraint 3) and its throughput and any restore timing are labelled development, never RTO evidence | Any claim of an independent failure or administrative domain; RPO under load; restore on another cluster or without the original card; dedicated-card KMS separation (the colocated development provider does not pass it, MVP §10 L736); BF4 | [ARCH] DEV-3 parallel package work at M1/M2 scope (MVP §21 L1563; PDE §7 L148); [PROPOSED] BAK content of the stage, consistent with SEAM-06 §9 (CP-005 retention replay and single-node restore) |
| **DEV-4** | Multi-card: second nv-stx cluster as the destination; restore on a different card without the original; KMS key recovery for the target; verifier admission of the target; DR promotion with each accepted evidence kind of §3.15.3 (old-cluster acknowledgement, independent fencing action, out-of-band isolation) and rejection of operator attestation alone; backup continuity after a card replacement (§3.21) | Nothing beyond DEV-3 | At least two independent clusters (source ≥ 1 card, destination ≥ 1 card), a dedicated KMS card for key-recovery tests, BF4 for production profiles | [ARCH] actual multi-card failure tests on independent nodes/failure domains, no VM substitutes (MVP §21 L1564; PDE §7 L149); [PROPOSED] BAK content of the stage |
| **M1** | Initial backup/restore through CP-005: `scheduled` profile, `NvStxCluster` destination, accepted checkpoints, basic restore with epoch advance, the protective hold on every restore whose protection state is uncertain (the scheduled profile has no ledger) and the `protection_rpo = "checkpoint-lag"` disclosure, `N/backup-policies`/`N/backups`/`N/restores` and coverage manifest entries, profile identity in backup/restore, export of a checkpoint; combined single-node BF3/BF4 development plus 3-4-node BF4 storage with a separate destination | Single-node development evidence only (reported separately) | 3-4-node BF4 cluster and a separate destination cluster | [ARCH] initial backup/restore, full OpenAPI/CLI and coverage manifest for M1 features (MVP §21 L1571; CPD §6 L249; COV §2 L53-L54; COV §4 L105); profile identity in backup/restore from M1 (MVP §4 L345); protective hold and protection-RPO disclosure without a ledger (MVP §14 L1013); [PROPOSED] the separate destination cluster and export of a checkpoint at M1 |
| **M2** | Continuous backup/PITR: `async-continuous` RPO qualification, optional `sync-remote-commit`, protection ledger, DR promotion, qualified third-party S3 destinations, isolated restore, bounded backlog under failed destinations, qualified backup providers; ransomware-style deletion and key-server recovery tests; baseline → baseline import admission | - | Multi-rack clusters, WAN-like link to the destination, dedicated KMS fleet | [ARCH] continuous backup/PITR, isolated restore, qualified backup providers, bounded backlog under failed destinations (MVP §21 L1572); RPO and restore requirements qualified under load at M2 (CPD §3 L123; CPD §6 L250; COV §2 L53; COV §4 L105); [PROPOSED] stage placement of the MVP §14 L1011 tests (ransomware-style deletion, key-server recovery), of `sync-remote-commit`, of the protection ledger, of qualified third-party S3 destinations, of DR promotion and of import admission. The stage of the transactional TiKV backup/restore path is OD-BAK-22 |
| **M3** | RTO at representative capacity, loss of the primary site, 8-64 nodes, rack/site qualification, operator-supplied plugin restore, sustained backlog and soak | - | Production-scale BF4 deployments | [ARCH] 8-64-node operations, operator-supplied plugin restore, revocation/upgrade/restore tests (MVP §21 L1573); rack/site recovery qualification at M3 (COV §2 L54); RTO from full restore exercises at representative capacity (MVP §14 L1011; MVP §18 L1366); [PROPOSED] placing the RTO record and primary-site-loss test at M3 |
| C-phase | Confidential encrypted recovery data, independent freshness checkpoint, recipient-encrypted export and confidential import admission | - | Confidential hardware | [ARCH] (CONF §14 C5-C6 L575-L589) |

## 10 Conformance tests

| ID | What | Level |
|---|---|---|
| CT-BAK-01 | `NXBK` header, segment, snapshot-part, inventory-part, ledger-entry and manifest golden vectors decode and re-encode byte-identically on aarch64 and x86_64 | golden-fixture |
| CT-BAK-02 | Unknown `object_kind`, `format_major`, `encryption_code` or required capability ⇒ reject; missing encryption code never read as none | unit |
| CT-BAK-03 | Repeated writes of the same repository key produce identical bytes; a different body for an existing key fails | unit + real-card |
| CT-BAK-04 | Merkle roots for inventory and receipts match fixtures, including empty and odd-leaf trees | golden-fixture |
| CT-BAK-05 | Proposal validation: each of A1-A13 violated in isolation ⇒ its code and no state change | unit |
| CT-BAK-06 | Kill CP-005 between data writes and the manifest; between manifest and proposal; after proposal before reply: `accepted` never advances falsely; resume or abandon works | real-card |
| CT-BAK-07 | Pause during an open attempt ⇒ proposal refused; resume continues; no checkpoint created by pause | real-card |
| CT-BAK-08 | Multi-partition transactions across a barrier: restore of each accepted checkpoint shows all or none of each transaction | real-card |
| CT-BAK-09 | Outbox frontier never passes the accepted vector under crash injection at every step of A-commit | real-card |
| CT-BAK-10 | GC race: overwrite/delete objects while a checkpoint is open; CP-017 proposals for records retired after the floor are refused; restore of the checkpoint is complete | real-card |
| CT-BAK-11 | Bucket owner cannot disable required backup; namespace admin cannot delete a required policy; outbox budget full throttles writes instead of dropping events; pausing a required policy without a `reason` fails `validation_failed` (`MGT_FIELD_INVALID`), and a pause with one is audited as `bak.policy.paused` with the required flag and the reason | real-card |
| CT-BAK-12 | Two namespaces with same-named objects back up to one destination bucket; repositories, credentials and inventories contain no foreign IDs; forged repository IDs fail uniformly | real-card |
| CT-BAK-13 | Eight transform combinations: encrypted sources stay ciphertext in the repository with `none` backup encryption; all-`none` namespace with no KMS deployed backs up and restores with zero KMS calls | real-card |
| CT-BAK-14 | Manifest contents: trust class, profile, security domains, schema IDs, extension state, key dependencies, explicit `none` present and validated | golden-fixture |
| CT-BAK-15 | Scan repositories and exports for key material, secret values and roots: none found | real-card |
| CT-BAK-16 | `sync_scope = All`: destination stopped ⇒ writes not acknowledged (`outcome_unknown`), versions committed locally; acknowledged writes all present after DR restore | multi-card |
| CT-BAK-17 | `sync_scope = ProtectionOnly`: legal hold set then source destroyed; DR restore reconciles the hold from the ledger | multi-card |
| CT-BAK-18 | Lag metric and status fields under destination slowdown; throttle policy raises `ThrottleSignal::BackupLag` and clients receive `ADM_THROTTLED` (`503 SlowDown`), never a `BAK_*` code; alert fires at threshold | real-card |
| CT-BAK-19 | Async continuous profile achieves the measured RPO target under the qualified workload | multi-card (M2) |
| CT-BAK-20 | Restore staging touches only `0x31/<restore_id>` and staged records; neighbours byte-identical before and after | real-card |
| CT-BAK-21 | Abort at every pre-promotion state leaves the namespace unchanged and staging reclaimed | real-card |
| CT-BAK-22 | Promotion: epoch advanced by ≥ 2^32, old lock tokens/credentials/sessions rejected, workflow locks recovery-blocked, LB rejects old epochs | real-card |
| CT-BAK-23 | `Rollback` with retained and held versions newer than the checkpoint: they survive; without acknowledgement unprotected newer data blocks promotion | real-card |
| CT-BAK-24 | Uncertain protection: expiry, GC and destructive admin denied until reconciliation; reconciliation cannot remove a hold | real-card |
| CT-BAK-25 | Crash during promotion batches resumes to the same final state | real-card |
| CT-BAK-26 | DR promotion without evidence, or with operator attestation alone, refused (`BAK_FENCE_EVIDENCE_REQUIRED`); with each accepted evidence kind of §3.15.3 succeeds; a requester cannot approve its own evidence; returning old cluster stays fenced: its namespace is `Suspended` (`dr_fenced`), and `reactivate` and restore promotion are refused with `DM_ILLEGAL_TRANSITION` (SEAM-02 OD-DM-21) | multi-card |
| CT-BAK-27 | Restore with a missing plugin and a revoked release: bindings suspended, dependencies reported, no substitute executes | real-card |
| CT-BAK-28 | Restore validation rejects foreign repository, wrong trust anchor, broken chain, unknown schema and missing key version | unit + real-card |
| CT-BAK-29 | Export contains only selected logical objects of the source namespace and no encoded records, envelopes or RecordIds | real-card |
| CT-BAK-30 | Import admission: baseline → baseline admitted; baseline → confidential `unsupported_feature`; confidential → baseline refused; import into the source namespace refused | unit + real-card |
| CT-BAK-31 | No API path returns or accepts a whole shared-database snapshot as a namespace backup | unit (API coverage) |
| CT-BAK-32 | Ransomware-style deletion: delete and overwrite many objects, restore the prior checkpoint, verify content and protection | multi-card (M2) |
| CT-BAK-33 | Loss of the primary site: DR promotion on the destination cluster within measured RTO | multi-card (M3) |
| CT-BAK-34 | Restore onto a replacement card without the original card's key; KMS recovers key versions; verifier admits the target first | multi-card |
| CT-BAK-35 | Repository verify detects a corrupted object and a missing object | real-card |
| CT-BAK-36 | Thinning never deletes an object referenced by a retained manifest; never touches another repository prefix | real-card |
| CT-BAK-37 | Transactional TiKV whole-deployment restore path qualified; afterwards every namespace is `uncertain` with an advanced epoch | multi-card (stage per OD-BAK-22) |
| CT-BAK-38 | Full checkpoint exceeding the snapshot-lease maximum is abandoned explicitly, never completed from a newer snapshot | real-card |
| CT-BAK-39 | Management coverage: every BAK operation in OpenAPI, CLI and coverage manifest with allowed/denied scope fixtures | unit + real-card |
| CT-BAK-40 | Bounded backlog under a failed destination over a long run: outbox and pinned bytes bounded by budget and throttle | multi-card (M2) |
| CT-BAK-41 | Replace a storage card that held namespace records while a policy is active and a checkpoint is open: continuity checks BC1-BC6 run, the open attempt is resumed or abandoned explicitly, a new checkpoint is accepted, and a forced gap is reported as `continuity = broken` with a new `Full` | multi-card |
| CT-BAK-42 | Backup then restore a namespace with Object Lock configuration, lock-policy records at several generations, retained and held versions and encrypted envelopes: every lock-policy generation, retention date, hold and needed envelope is identical after promotion | real-card |
| CT-BAK-43 | ID registry: every BAK ID prefix (`bp`, `br`, `ck`, `rd`, `xp`, `im`, `bt`, `fe`) is unique across the SEAM-02 registry including SEAM-25, and text forms round-trip | unit |
| CT-BAK-44 | Back up and restore (`Replace`, then `Rollback`) a namespace with encrypted records and a rotated key (a `0x26` superseding envelope): every restored record keeps its RecordId, passes the SEAM-04 header, trailer and AEAD checks and decrypts with the restored envelopes; a RecordId live with other bytes stops the restore with `BAK_REPOSITORY_INTEGRITY` | real-card |
| CT-BAK-45 | Key destruction is refused (no `KeyRetentionClearance`, SEAM-22 `KMS_BACKUP_DEPENDENCY`) while any retained checkpoint lists the key version; after thinning removes the last such manifest the clearance is issued; a destruction request that already carries the full SEAM-22 `destroy_approvals` is still refused with `KMS_BACKUP_DEPENDENCY` while the entry exists (no operator override); a proposal whose `key_dependencies` omit a version a counted record needs is rejected (A13) | real-card |
| CT-BAK-46 | The §3.7.4 family table names every namespace-domain family in `schemas/records/md/key-layout.v1.toml` (diff test); a manifest listing an unknown family fails V4 | unit |

## 11 Related seams

| Seam | Relationship | Shared types/rules |
|---|---|---|
| SEAM-01 WS (`SEAM-01-workspace-crates.md`) | Crate home `nv-stx-backup` (L2), layer edges, kernel `protection` module | OD-WS-08 |
| SEAM-02 DM (`SEAM-02-domain-model.md`) | IDs, profile/trust class, generation newtypes, scoped token kind 4, namespace lifecycle `Restoring`, entered at promotion (OD-BAK-13 (a), adopted by SEAM-02, SEAM-03 and SEAM-06); the DR-fence transition to `Suspended` with `suspension_reason = dr_fenced` for a returning old authority and its exit rule (§3.15.3; SEAM-02 OD-DM-21); the `NXBK` encryption code `0x0203` `aes-256-gcm-seg-v1` registered in §3.11 there | ID kinds `0x0080-0x008F` (`0x0080-0x0087` used), unique prefixes; `NamespaceProfileRef`, `ProfileVersion`, `PolicyGeneration`, `ProviderProfileGeneration`, `NamespaceEpoch`, `MvccLeaseId`, `ServiceInstanceRef`, `MetadataDeploymentId` (0x002C); representation family `0x02` |
| SEAM-03 MD (`SEAM-03-metadata-store.md`) | Record bytes, `0xB0` (including kind `0x0B` with the `sub:u64` suffix), `0x31` staging, leases, barrier, outbox, `touched_keys`, `retiring_since_ts` (the `GcSnapshot` timestamp, §3.15 there), the family registry §3.7.4 mirrors | §3.4.4, §3.12, §3.14, §3.15, §3.21 there |
| SEAM-04 PF (`SEAM-04-persistence-format.md`) | Verbatim record bytes; restore writes; reclaim after backups release | representation tags |
| SEAM-05 IO (`SEAM-05-object-io-protocol.md`) | `pre_ack` gate, `PublishRestore(RestorePublication)` (fields and guards defined in §3.15.1 step 2), `PublishImport`, backup pin row. SEAM-05 §2 says CP-005 "holds backup pins"; per MVP §14 L997 the kernel owns source pins and CP-005 only causes them, which SEAM-05 §3.23 ("CP-005 via kernel") already reflects | pin table §3.23 |
| SEAM-06 LK (`SEAM-06-locking-fencing.md`) | Epoch advance, `fence_state` (`promoting{restore_id}` from promotion, `fenced{successor_ref}` on a returning old authority), protective hold, `ProtectionChangeEvent`, recovery-blocked locks with counter + 2^32, fence evidence, `KeyRetentionClearance` reading BAK key dependencies | §3.17, §3.18 there; OD-LK-22 with OD-BAK-19 |
| SEAM-09 TR (`SEAM-09-data-transport.md`) | Encoded fetch, purpose `Backup`/`Export` | `TransferPurpose` |
| SEAM-12 NET (`SEAM-12-network-topology.md`) | Owns the `EgressGrant` record (owner `Provider("cp-005")`, purpose E-11) and the `Destination` type of the backup destination; `DestinationProfile` refers to the grant by `EgressGrantId`, never by `EndpointRef`; DR endpoint cutover | `EgressGrant`, `EgressGrantId`, `Destination` (§3.5 there) |
| SEAM-13 ID (`SEAM-13-service-identity.md`) | CP-005 and storage identities, signatures, restore-target admission, replacement | §3.22 there |
| SEAM-14 AUZ (`SEAM-14-authn-authz.md`) | Backup/restore `mgmt:` `ActionId`s, each `mgmt:` + the SEAM-17 `OperationName` (underscores, generated; OD-AUZ-09). `separation_of_duties = true` on `mgmt:namespaces.restores.promote` and `mgmt:namespaces.restores.fence_evidence`, held by `namespace.security-admin`; `namespace.backup-admin` holds the rest of §3.18.1 that SEAM-14 §3.9 assigns to it. Credentials are never reactivated | §3.9 there; INV-AUZ-46 |
| SEAM-15 KEY (`SEAM-15-key-provider.md`) | `backup-wrap`, `BackupWorker` (placement OD-KEY-19 with OD-BAK-21), key retention for backups | CT-KEY-40 |
| SEAM-16 EXT (`SEAM-16-plugin-extension.md`) | `nv-stx.recovery.v1` hosting as a `process` provider, `nvpv/1` transport with `REQUEST`/`RESPONSE` for the family's `host_methods[]` and `session_secret`, the `ConnectorEgressPolicy` and MD `0x0E` Destination record paired with the E-11 grant, extension state restore | §3.8, §3.19.2, §3.19.5, §3.24, §3.27 there; OD-BAK-20 = OD-EXT-29 |
| SEAM-17 MGT (`SEAM-17-management-api.md`) | Routes (including `N/imports` and `N/restores/{restore_id}/fence-evidence`, OD-BAK-16 resolved), operations from which SEAM-14 action IDs are generated, CLI, `/v1/recovery/control-state` | §3.20 route family table |
| SEAM-18 TEL (`SEAM-18-telemetry-audit.md`) | `bak.*` audit range (every kind A1, never sampled), RPO gauge and BAK metrics, transfer accounting; R2 is the independent audit copy that OD-BAK-23 relies on | `0x0009xxxx`; §3.6, §3.8 there |
| SEAM-19 DEP (`SEAM-19-deployment-runtime.md`) | `nv-stx-provider@cp-005` unit, budgets, resource presets | process catalogue |
| SEAM-20 ERR (`SEAM-20-errors-retries.md`) | `BAK_*` codes, kinds, retry classes | domain `0x18` |
| SEAM-21 ADM (`SEAM-21-admission-quotas.md`) | Backup budgets, lag throttle (BAK raises `ThrottleSignal::BackupLag`, ADM implements it and returns `ADM_THROTTLED`), staging and import quota | §3.19 there; `ReservationKind::Restore` |
| SEAM-22 KMS (`SEAM-22-kms-service.md`) | KMS state-store backup, independent key recovery, key-version retention: guard 3 reads the backup key-dependency facts of §3.12.1 and has no operator override; R4 `ImportNamespaceSection` for DR and replacement-authority restores; key domain `Restoring` from promotion start (or R4 import) to promotion end; staging-time `backup-wrap` `UNWRAP` and `metadata-value` `OPEN` admitted by SEAM-22 §3.8 while the domain is `Restoring` (`Staging`), after V6 admission and bound to the `restore_id`, none while `Promoting` (§3.14.3) | §3.8, §3.20, §3.21 there |
| SEAM-23 CON (`SEAM-23-console-distribution.md`) | None for backup state: backup policy is cluster-authority state that a console client changes only through the cluster API; the console never marks DR fencing; console-store backup is an operator procedure | §3.15.2 there, OD-CON-10 |
| SEAM-25 BIL (`SEAM-25-billing-metering.md`) | Shares the `0x0080-0x009F` ID range; backup storage may become a metered quantity; restore promotion is a metering level boundary (`MeteringBoundary::Restored`, appended by §3.15.1 step 8) | ID range split (OD-BIL-01, OD-BAK-14); BAK avoids BIL prefixes `ba` and `rt`; §3.8 and §6 there |
| SEAM-26 NVP (`SEAM-26-nvidia-platform.md`) | Clock quality feeds LK time used for absolute retention dates | none direct |

## 12 Open decisions

| ID | Question | Options | Recommended default | Decide by |
|---|---|---|---|---|
| OD-BAK-01 | Body encoding of manifests and seals | (a) protobuf, deterministic, no maps; (b) CBOR canonical | Interim (M0 freeze, 6 November 2026): (a), matching SEAM-03 record bodies | M0 |
| OD-BAK-02 | PITR granularity | (a) accepted checkpoints only; (b) arbitrary timestamp by replaying segment events inside a window | (a) in M2; (b) later, because per-event full values are not in segments | M2 |
| OD-BAK-03 | Receipt authentication | (a) provider-session MAC + manifest readback; (b) kernel performs its own destination readback | Interim (M0 freeze, 6 November 2026): (a); add (b) as a sampled check in `verify` | M0 |
| OD-BAK-04 | Manifest signing key | (a) CP-005 service identity; (b) KMS `key-record-verify` key; (c) both | Interim (M0 freeze, 6 November 2026): (a), works without a KMS; ML-DSA when SEAM-13 admits it | M0 |
| OD-BAK-05 | `Rollback` handling of unprotected post-checkpoint data | (a) explicit acknowledgement flag; (b) keep as noncurrent versions; (c) forbid rollback on live namespaces | (a); protected data always carried forward | M1 |
| OD-BAK-06 | Lock state after restore: SEAM-03 §3.21 "Orphaned" vs SEAM-06 "recovery_blocked" | align on one | Resolved (31 Oct 2026 verification): SEAM-03 §3.21 now says `RecoveryBlocked` (SEAM-06); no change needed | Resolved |
| OD-BAK-07 | MD interface additions: `touched_keys` in outbox events, `retiring_since_ts` on reclamation candidates, and a `sub:u64` tuple suffix for `0xB0` kind `0x05` | (a) add all three to SEAM-03; (b) CP-005 periodic `Full` only, per-record backup pins, and checkpoint listing by scan | Interim (M0 freeze, 6 November 2026): (a) | M0 |
| OD-BAK-08 | Bucket-scoped restore | (a) not in v1; (b) restore selected buckets with partial promotion | (a); export/import covers selective copies | M2 |
| OD-BAK-09 | In-progress multipart uploads at restore | (a) not restored; (b) restored with parts | (a); documented S3 behaviour: clients restart uploads | M1 |
| OD-BAK-10 | Identity preservation at restore (the DR attestation part moved to OD-BAK-19) | (a) keep version/generation IDs, reallocate RecordIds; (b) keep version/generation IDs and RecordIds | (b) (changed from (a) at the cross-seam reconciliation): SEAM-04 binds `record_id` into the record header, the trailer and the AEAD associated data (SEAM-04 §3.11) and checks it on read, so a verbatim record cannot move to another ID without decrypting; random 128-bit IDs do not collide in `Replace` or DR; in `Rollback` a live identical record is reused through a reuse pin and a live different one fails `BAK_REPOSITORY_INTEGRITY` | M1 |
| OD-BAK-11 | Restoring an unsealed checkpoint | (a) only with `allow_unsealed` and full verification; (b) never | (a) | M1 |
| OD-BAK-12 | Full checkpoint duration vs snapshot-lease maximum (24 h) | (a) raise the `BackupReader` maximum to 7 d with retention-cost reporting; (b) keep 24 h and cap namespace size | (a), qualified in M2 against MVCC growth | M2 |
| OD-BAK-13 | Namespace lifecycle for staging and DR | (a) `Restoring` only at promotion; DR target registered `Unavailable` (needs SEAM-02 transition `Unavailable → Restoring`); (b) `Restoring` from restore acceptance | Resolved (a) (cross-seam reconciliation, 31 Oct 2026): SEAM-02 §3.15, SEAM-03 §3.20 and SEAM-06 §3.17 step 1 enter `Restoring` (LK `promoting{restore_id}`) only when promotion begins, and SEAM-02 has `Unavailable → Restoring` for DR targets | Resolved |
| OD-BAK-14 | Split of the shared `0x0080-0x009F` ID range | BAK `0x0080-0x008F`, BIL `0x0090-0x009F`; or interleaved | Interim (M0 freeze, 6 November 2026): split as stated | M0 |
| OD-BAK-15 | Baseline export encryption | (a) explicit `none` over TLS; (b) recipient public-key encryption in baseline | (a); (b) reserved for the confidential layer (API-C08) | M2 |
| OD-BAK-16 | Route names not in ADMIN (`N/imports`, fence-evidence sub-resource) | names here or SEAM-17 renames | Resolved: names kept, registered in SEAM-17 §3.20 (`N/imports` `POST`, `GET` list and item; `N/restores/{restore_id}/fence-evidence`; with the action sub-routes of §3.18) | Resolved |
| OD-BAK-17 | Development destination on fsp01 | (a) loopback to the card's own S3 endpoint under a separate tenant; (b) S3 server on the shared fsp01 host; (c) remote S3 over the lab network | (a) first (no host change); (b) only with the operator's approval because fsp01 is shared | DEV-3 |
| OD-BAK-18 | CP-005 hosting | (a) separate provider process beside nv-stx-storage (SEAM-16 proposal); (b) in-process in nv-stx-storage | Interim (M0 freeze, 6 November 2026): (a): outside the data-path failure boundary; revisit if the sync gate latency budget needs (b) | M0 |
| OD-BAK-19 | Evidence that the old authority is fenced before DR promotion (shared with SEAM-06 OD-LK-22) | (a) old-cluster signed fence acknowledgement; (b) independent revocation of the old members' admission and credentials plus expiry of their bounded leases; (c) out-of-band isolation evidence recorded by an independent authority; (d) operator attestation alone | Accept (a)-(c), each with a security-administrator approval that is not the requester; never (d), because an attestation cannot fence a partitioned old cluster (MVP §7 L572; ADMIN §9.4 L318, L320) | M1 (with SEAM-06, SEAM-13) |
| OD-BAK-20 | Transport direction for CP-005 → kernel calls (`RecoveryHost`, `RestoreHost`, `ImportHost`) over SEAM-16 `nvpv/1`; the same decision as SEAM-16 OD-EXT-29, which owns it | (a) a provider-initiated `REQUEST`/`RESPONSE` message pair in `nvpv/1` scoped to the family's `host_methods[]`; (b) CP-005 calls a separate kernel endpoint on nv-stx-storage with its own service identity; (c) invert the design so every kernel read is pushed inside `DISPATCH` results | Interim (M0 freeze, 6 November 2026): (a), as OD-EXT-29: SEAM-16 §3.19.5 now specifies `REQUEST` (`0x14`)/`RESPONSE` (`0x15`) and §3.19.2 lists the `nv-stx.recovery.v1` host methods with `session_secret = true`; one authenticated channel, capabilities stay bound to the admitted provider session and ticket | M0 (with SEAM-16, OD-EXT-29) |
| OD-BAK-21 | Where backup bodies are encrypted when `backup_encryption = Encrypted` | (a) CP-005 encrypts with per-object DEKs handed out by the kernel, which holds the `backup-wrap` lease (`BackupWorker` in nv-stx-storage); (b) the kernel encrypts bodies before they leave nv-stx-storage, so CP-005 never sees a DEK; (c) CP-005 holds the `BackupWorker` lease itself | Interim (M0 freeze, 6 November 2026): (b) if the per-object cost fits the M0 resource presets, else (a); never (c), to keep working keys in storage processes as SEAM-15 OD-KEY-19 recommends | M0 (with SEAM-15) |
| OD-BAK-22 | Stage that qualifies recovery ordering and the transactional TiKV backup/restore path, which MVP §14 L1007 makes "part of the backup gate" | (a) M1, the first backup gate (SEAM-03 §9 places it there); (b) M2 with continuous backup/PITR | Interim (M0 freeze, 6 November 2026): (a) for ordering and the whole-deployment TiKV path, re-run at M2 under the continuous profile | M0 |
| OD-BAK-23 | Are the namespace audit families `0x90`-`0x93` (SEAM-18 R1 sealed batches, stream heads and cursors) part of a namespace backup | (a) no: audit stream heads and cursors start fresh at promotion, and the independent audit copy is SEAM-18 §3.8 R2 written by CP-006; a namespace with no qualified R2 sink discloses that its audit history is not recoverable after a site loss; (b) copy sealed R1 batches into the repository as a read-only archive that is never restored into the live stream; (c) restore R1 batches into the live stream | Interim (M0 freeze, 6 November 2026): (a); (b) if M0 review finds that a namespace may run without an R2 sink in production; never (c), because restoring a gap-free stream head would rewind it | M0 (with SEAM-18) |
| OD-BAK-24 | Operator-directed import from a confidential namespace into a baseline namespace (MVP §4 L347 covers any trust-class transition; CONF §14 C6 L589 forbids automatic downgrade and post-cutover rollback) | (a) refused by the baseline and by the C-phase until the confidential layer defines a protected-recipient export path; (b) allowed in the C-phase as an explicit, audited, operator-directed export with disclosure | (a) | C-phase (with CONF C6) |

## 13 Change protocol

Changing this seam requires, in the same change set (see router skill `nv-stx-seams` and guard skill `nv-stx-seam-backup-recovery`):

1. This document (version bump, changelog, invariant/test IDs append-only; retired IDs marked "Retired").
2. `crates/nv-stx-backup/` (types, codecs, `SEAM_VERSION`), the SEAM-24-tagged code in `crates/nv-stx-kernel/src/protection/recovery.rs`, and `providers/cp-005-backup/`.
3. `schemas/rpc/bak/`, `schemas/records/bak/`, `schemas/formats/bak/` (including golden fixtures), `schemas/config/bak/`, `schemas/openapi/bak-*.json`, `schemas/errors/bak.v1.toml`, `bak.*` rows of `schemas/telemetry/audit-kinds.v1.yaml`.
4. Real consumers rerun on the development card: CP-005 scenarios, CP-007/CP-008 state fixtures, CP-017 reclaim guard, CP-019 lease/outbox paths [ARCH] contract changes rerun real consumers (MVP §21 L1563; PDE §7 L148).
5. Neighbour documents whose interface rows change: SEAM-02 (ID kinds, generation newtypes, lifecycle, encryption representation codes), SEAM-03 (`0xB0` kinds and `sub:u64` suffix, the family registry mirrored in §3.7.4, `touched_keys`, `retiring_since_ts`, staging), SEAM-05 (`pre_ack`, `PublishRestore`/`RestorePublication`, pin row), SEAM-06 (§3.17 steps and `fence_state`, fence evidence, OD-LK-22, §3.18 clearance inputs), SEAM-12 (`EgressGrant` of E-11), SEAM-13 (signatures, admission), SEAM-14 (backup/restore action IDs and descriptors), SEAM-15 (`backup-wrap`, `BackupWorker` placement), SEAM-16 (family registry, `host_methods[]`, `ConnectorEgressPolicy`), SEAM-17 (routes, CLI, `S/recovery-plans` continuity status), SEAM-18 (audit kinds, metrics), SEAM-20 (codes), SEAM-21 (throttle), SEAM-22 (key recovery, guard 3, staging leases), SEAM-25 (shared ID range and prefixes, `MeteringBoundary::Restored`), SEAM-01 (`layers.toml` same-layer edges of §3.2).
6. `API-COVERAGE` manifest entries API-B21, API-B22 and CP-005 when an operation changes [ARCH] (ADMIN §10 L374).

## 14 Source trace

| Requirement / statement | Citation |
|---|---|
| Required backup cannot be disabled by a bucket | MVP §1 L24; CPD L53; MKT L129 |
| Independent backup target is a permitted integration endpoint | MVP §3 L80, L152, L177; CPD L59 |
| Backup manifests carry format versions and namespace/security-domain context | MVP §4 L339 |
| Profile identity in backup/restore from M1; centralized export-destination checks | MVP §4 L345 |
| Trust-class migration via export/import; define the destination admission/import boundary | MVP §4 L347; CONF §15.3 L633-L637 |
| Propagate namespace/profile/generation through backup paths | MVP §4 L349 |
| Backup reader protected timestamps, MVCC/pin separation, never drop required backup protection | MVP §6 L403-L405; CHECK L54 |
| Namespace logical backup repository | MVP §6 L411, L422 |
| Scoped backup/export/restore; shared snapshots privileged | MVP §6 L434; MKT L86 |
| Restore handles not replayable across namespaces | MVP §6 L450 |
| Backup in weighted fairness | MVP §6 L460 |
| Recovery records block teardown; restore issues new generations, locks stay blocked | MVP §6 L464-L466 |
| Mutation outbox for backup events | MVP §6 L482 |
| Preserve retention, holds, lock-policy generations, key envelopes; no timer restart; continuous backup separately qualified, not Cloudian replication parity | MVP §7 L556 |
| Backup cluster not a lock authority; DR fences old authority and advances epoch | MVP §7 L572 |
| Restore/import publication passes the same guards | MVP §9 L599; MKT L237 |
| Recoverable key versions for retained backups; backup key hierarchies | MVP §10 L645, L680, L708, L742 |
| Backup encryption is a selected capability | MVP §10 L649; CPD L55, L275; MKT §17 L760 |
| Copy does not transfer backup history | MVP §10 L657 |
| KMS recovery independent of S3/TiKV/console | MVP §10 L678 |
| Protect incomplete backup checkpoints from GC; compaction waits for backups | MVP §10 L746-L752 |
| CP-005 boundary, kernel ownership, no arbitrary receipt as proof | MVP §14 L997; MVP §20 L1475, L1498 |
| Backup contents include bindings, receipts, lineage, schema IDs; restore floors | MVP §14 L999; MKT §16 L718; CPD L265 |
| Continuous protection stream, destination grants, logical repositories, `none` | MVP §14 L1001 |
| Third-party S3 only after qualification; no foreign records | MVP §14 L1003 |
| Outbox copy, durable checkpoint only when reconstructable, replay order | MVP §14 L1005 |
| Barrier across partitions; TiKV backup path in the gate; never discard needed ranges | MVP §14 L1007 |
| RPO ≤ 5 s async; lag exposure; sync remote-commit | MVP §14 L1009 |
| RTO from exercises; fenced staging; no shared rewind; tests without original card | MVP §14 L1011 |
| Protective hold, protection ledger, epoch before writes | MVP §14 L1013 |
| Desired state includes backup | MVP §15 L1027 |
| `/v1/recovery` minimal API; CLI `backup` group | MVP §15 L1029, L1077; ADMIN §9.4 L320 |
| Audit backup checkpoints; RPO metric; traffic class | MVP §16 L1091, L1093, L1119-L1121 |
| Replacement-card recovery; database recovery process | MVP §17 L1199-L1203 |
| Backup continuity confirmed before a replacement returns to allocation; returning nodes quarantined (§3.21) | MVP §17 L1206, L1208 |
| Interrupt backups; per-namespace restore; namespace-only backups | MVP §18 L1266, L1295, L1300 |
| Retained backup recovery; KMS rebuild | MVP §18 L1319-L1321 |
| Backup/restore compatibility; no false checkpoint | MVP §18 L1325, L1331 |
| Backup readers vs GC; eight combinations with backup/restore | MVP §18 L1339, L1342 |
| Backup recovery API coverage; real-device restore validation | MVP §18 L1346, L1366 |
| Kernel owns backup pins and accepted recovery checkpoints | MVP §20 L1436 |
| Product-service plugin class for backup orchestration | MVP §20 L1445 |
| Plugin change warning covers backups | MVP §20 L1452-L1456 |
| Stage deliverables M1 initial backup, M2 PITR, M3 restore qualification | MVP §21 L1571-L1573; CPD §6 L249-L250; COV §2 L53-L54 |
| Realtime backup and durability requirements | MVP §22 L1615, L1617 |
| Confirm destination and RPO/RTO targets; destination/protocol scope | MVP §23 L1682, L1690 |
| Scoped restore qualification | MVP §23 L1700 |
| Backup routes and semantics | ADMIN §4 L151; ADMIN §9.4 L317-L318 |
| Idempotency and long-running operations | ADMIN §3 L100-L101 |
| Destinations, secret references, jobs | ADMIN §9.2 L284-L286 |
| CP-005 destination profile and minimum evidence | CPD §3 L119-L123 |
| CP-019 backup/restore scope; core backup barriers before CP-005 | CPD L159, L218-L219, L242 |
| CP-005 API coverage and stages | COV §4 L105; COV §2 L53-L54, L64 |
| Confidential export grants and recovery | COV §9 L226, L228 |
| Restore isolation and restore behaviour acceptance; foreign backup/restore requests fail without leaks | MKT §17 L752, L756 |
| Trust class bound into backup manifests | CONF §1.2 L46, L50 |
| Encrypted recovery data and latest trusted checkpoint off-provider | CONF §5 L172; CONF §5.6 L251; CONF §12 L427, L429 |
| Continuous encrypted backup and independent copy | CONF §8 L337 |
| Restored plugin state with the namespace (confidential) | CONF §14 C5 L575-L577 |
| No downgrade into an ordinary namespace | CONF §14 C6 L589 |
| Restored state needs current freshness; recovery reconciles bytes, keys, history | CONF §15.2 L627-L629 |
| Namespace backup product configuration uses the schema engine | PCFG L60 |
| DEV stages and mandatory first-party use | PDE §7 L139-L153; MVP §21 L1560-L1564 |
| M0 freezes and deliverables (schemas, ownership, destination pin) | MVP §21 L1566, L1570; CPD §3 L121; MVP §23 L1682, L1690 |
| Host-exported disks do not satisfy the DPU-owned disk constraint (fsp01 NVMe-oF data disk) | MVP §1 L48 |
| S3 success only under the declared durable profile; reconcile ambiguous outcomes | MVP §9 L597 |
| Independent backup endpoints, secret references without readback, connection qualification | COV §2 L64; ADMIN §9.2 L284-L285 |
| DR promotion never accepts unauthenticated takeover; control/KMS state restore | ADMIN §9.4 L320 |
| Colocated development KMS does not pass dedicated-card separation | MVP §10 L736 |
| No historical compatibility machinery | MVP §23 L1690 |
| Tiering is not independent backup | FUTURE-FEATURES L120 |
| Verifier signs scoped admission results | MVP §3 L145 |
| Chunk identity authenticated as associated data (restored records keep their RecordId) | MVP §10 L639; MVP §5 L375 |
| Bucket encryption profile chosen at bucket creation, explicit `none` included | MVP §10 L653 |
| Required security audit never silently dropped (no sampled `bak.*` kind) | MVP §16 L1195 |
| No automatic downgrade or post-cutover rollback; transitions by operator-directed import | CONF §14 C6 L589; CONF §15.3 L635; MVP §4 L347 |
| Protected destination/export admission for confidential exports | COV §9 L226; CONF §15.3 L637 |
| u64 values outside the JavaScript safe range travel as exact-number strings | PCFG §2 L50 |

## Changelog

<!-- nv-stx:seam-changelog begin (generated: add a fragment under PLANS/architecture/seams/changelog/SEAM-24/, then the train's stamp PR runs `cargo xtask seam-stamp`; never edit this block) -->
| Version | Date | Change |
|---|---|---|
| 0.1 | 31 October 2026 | Initial draft for the M0 freeze |
| 0.1 | 31 October 2026 | Verification pass: DR fence evidence no longer accepts operator attestation alone (aligned with SEAM-06 OD-LK-22; new OD-BAK-19); restored workflow-lock counters jump by 2^32 as SEAM-06 §3.17 requires (was + 1); CP-005 ⇄ kernel transport moved from SEAM-08 `nvrpc/1` to SEAM-16 `nvpv/1` (new OD-BAK-20); ID prefixes `rt`/`ba` changed to `rd`/`bt` to avoid SEAM-25 collisions; corrected citations (M0 is MVP §21 L1570 not L1571; MVP §9 L597 replaces the FFI line L292; MKT §16 L718 replaces the event-replay line MKT L333; MVP §23 L1690 for "no historical compatibility machinery"; SEAM-03 §3.8 transaction bound; SEAM-05 §3.23 pin row); retagged [ARCH] items that cited seam documents or mixed proposals (INV-BAK-01/-02/-03/-05/-08/-16/-20/-23, destination audit kinds, LB key purposes, stage rows); added backup continuity after rebuild (§3.21, MVP §17 L1206), Cloudian non-parity and lock-policy generation preservation (MVP §7 L556), PCFG schema engine for policy, COV API-B32 and MKT §17 L756 isolation, families `0x18`/`0x21`, commitment structs, receipt session secret, `BackupWorker` placement (OD-BAK-21), TiKV path stage (OD-BAK-22); stage table states the NVMe-oF disk constraint (MVP §1 L48) and the one-card limits; OD-BAK-06 resolved; appended INV-BAK-25..27, CT-BAK-41..43 |
| 0.1 | 31 October 2026 | cross-seam audit fixes: CP-005 destination grants are SEAM-16 `EgressGrant`/`EgressGrantId` (EXT 0x0049 `xg`, §3.24 there), not SEAM-14's bucket-output `DestinationGrant` (§1 neighbour table, §3.5 `BackupPolicy.destination`, §3.9.2, §3.14 `RestoreRecord.source`, §3.19 audit details, §11); restore metrics renamed to `nvstx_backup_restore_bytes_total` and `nvstx_backup_restore_state` (SEAM-18 §3.11 subsystem `backup`); audit kinds published as `bak.*` rows of `schemas/telemetry/audit-kinds.v1.yaml` instead of an unversioned `schemas/telemetry/audit/bak-events.json` (header, §13). No IDs changed |
| 0.1 | 31 October 2026 | Cross-seam reconciliation: SEAM-02 types in ticket, manifest and seal (`MvccLeaseId`, `NamespaceProfileRef` with u64 `ProfileVersion`, generation newtypes, `ServiceInstanceRef` + SPKI digest, `MetadataDeploymentId`), lowercase IDs and string u64s in JSON; `NXBK` `encryption_code` uses SEAM-02 family `0x02` (`0x0201` none, `0x0203`); §3.7.4 lists every SEAM-03 namespace family (`0x0F`, `0x19`, `0x25`-`0x28`, `0x90`-`0x93`, `0xC0`-`0xC2`, derived-output grants) with epoch/token-key text moved to `0x0F`; restore keeps RecordIds (OD-BAK-10 default now (b), `reserve_record`); MD key-dependency index `0xB0` kind `0x0B` (§3.12.1) for SEAM-06/SEAM-22 clearance; `promoting{restore_id}` replaces `restoring`; `RestorePublication` and its guards; staging key path (`restore_key`, R4 import, key domain `Restoring`→`Active`); `MeteringBoundary::Restored` at promotion; destination grant is a SEAM-12 `EgressGrant` plus SEAM-16 `ConnectorEgressPolicy` (`DestinationProfile.egress_grant`, no `EndpointRef`); `nvpv/1` `REQUEST`/`RESPONSE` per SEAM-16 (OD-BAK-20 = OD-EXT-29), CP-005-initiated `open_checkpoint`, `begin_export`/`export_read`; SEAM-14 `mgmt:` action IDs; lag throttle via SEAM-21 (`BAK_RPO_LAG_EXCEEDED` retired); no sampled audit kind (`bak.ledger.appended` dropped for a metric); console has no backup role and marks no DR fencing; `retiring_since_ts` per SEAM-03; per-policy ledger entries; citation and tag fixes (MVP §3 L145, COV §9 L226, INV-BAK-13/-19/-24, §9 M1/M2); OD-BAK-13 and OD-BAK-16 resolved; OD-BAK-23, OD-BAK-24, INV-BAK-28..29 and CT-BAK-44..46 appended; verifier/console names marked [PROPOSED] decision named by product owner 31 Oct 2026 |
| 0.1 | 31 October 2026 | Cross-seam adjudication: §3.15.3 now cites the SEAM-02 §3.15 DR-fence transition and `suspension_reason = dr_fenced` (no longer "requested"); `reactivate` and restore promotion (§3.15.1 step 1) are refused while it is set; the exit is SEAM-02 OD-DM-21 (default: only through delete), which replaces "explicit reconciliation"; CT-BAK-26 and the SEAM-02 interface row updated |
| 0.1 | 31 October 2026 | Cross-seam adjudication: §3.7.4 now names the SEAM-03 §3.4.4 namespace AUZ families `0x42` NamespaceMembership and `0x43` NamespaceRoleBinding (backed up; restored verbatim with owner and scope checks; no credential, session or writer ownership reactivated) and `0x44` DestinationGrant (backed up; usable only through a binding that has passed current admission), replacing the "family not yet assigned by SEAM-03" row; CT-BAK-46 unchanged (it diffs against `key-layout.v1.toml`). No IDs changed |
| 0.1 | 31 October 2026 | Cross-seam adjudication: SEAM-22 §3.20 guard 3 has no operator override, so the "approved loss" removal path was dropped from §3.12.1 and INV-BAK-28 and a `BackupKeyDependency` entry ends only by kernel-verified thinning; CT-BAK-45 adds a refusal paired with full approvals; §3.14.3 and §11 cite the restore-scoped staging leases as admitted by SEAM-22 §3.8 in `Restoring` (`Staging`), none while `Promoting`; no ID renumbered |
| 0.1 | 31 October 2026 | Cross-seam adjudication (SEAM-14 OD-AUZ-09): §3.18 `mgmt:` IDs are `mgmt:` + SEAM-17 `OperationName` with underscores (`backup_policies`, `fence_evidence`, `reconcile_protection`), mirroring SEAM-17 §3.20 (formerly hand-written with hyphens); the requested non-route descriptor formerly `mgmt:namespaces.backup-policies.pause-required` is withdrawn (SEAM-14 never registered it), and pausing a `required` policy now needs a non-empty `reason`, audited in `bak.policy.paused`; §7, §11 and CT-BAK-11 updated |
| 0.1 | 31 October 2026 | `CheckpointProposal.provider_release` is typed `ArtifactDigest` (SEAM-02 §3.7b; SEAM-19 semantics), the one release/artifact digest type |
| 0.1 | 31 October 2026 | Cross-seam convergence round 1: SEAM-02 `dr_fenced` DR-fence transition and OD-DM-21 exit (§3.15.1, §3.15.3, CT-BAK-26, §11); §3.7.4 rows for SEAM-03 families `0x42`/`0x43` and `0x44`, and `0x07` subject/SID rows; no operator override of SEAM-22 guard 3 (§3.12.1, INV-BAK-28, CT-BAK-45) and SEAM-22 §3.8 staging leases in `Restoring` (`Staging`) (§3.14.3, §11); generated underscore `mgmt:` IDs, with the non-route pause descriptor withdrawn for a mandatory pause `reason` (§3.18, §3.19, §7, §11, CT-BAK-11); `provider_release: ArtifactDigest` (§3.8). No ID renumbered or reused |
| 0.1 | 1 November 2026 | D25-D29 sweep (lane nv-stx, doc owner): the §9 DEV-3 fsp01 cell follows D25 (`card-guard` heartbeat, throttle-signal pull-back, no run cap); version unchanged (editorial, no contract change) |
| 0.2 | 3 November 2026 | SEAM-03 0.16 follow-up (lane nv-stx5, D36 D12 part 3a; SEAM-03 change protocol: a new namespace-domain family needs a §3.7.4 row): §3.7.4 names SEAM-03's new namespace family `0x45` S3CredentialById (backed up, metadata only; restored with its `0x08` row, which restores as revoked; never re-pointed). CT-BAK-46 unchanged (it diffs §3.7.4 against `key-layout.v1.toml`). No ID added or renumbered |
| 0.3 | 4 November 2026 | SEAM-03 0.21 follow-up (lane nv-stx5, Q1 #577; SEAM-03 owner review B2, lane nv-stx): SEAM-03 R17 stores the sealed S3 secret in the `0x08` value, against this seam's "never secret material" and SEAM-03 CT-MD-62. The §3.7.4 `0x08` row now points to SEAM-03 OD-MD-31 (recommended (b): the sealed secret in its own family, not backed up) and says no reader backs up or exports `0x08` until it closes. After the owner's re-review (N1): the `0x45` row is held back with its `0x08` (R18 makes a `0x45` alone unpromotable); promotion batches keep `0x08` with `0x45` and `0x02` with `0x03`; under (b), promotion writes each restored `0x08` `REVOKED` and deletes the secret rows (the owner's amendment 1). After the SEAM-24 owner's review (lane nv-stx6): the batch rule names every SEAM-03 commit coupling (also `0xC1`/`0xC2` with their bucket's `0x03`, and deletes), with a pointer at §3.15.1 step 2; §3.15.1 step 5 carries the `REVOKED` rewrite and the secret-row deletion; the BAK checklist mirrors both. Text only; no backup code exists. No ID added or renumbered |
| 1.0 | 6 November 2026 | M0 freeze (operator decision 7b.2, 6 November 2026; WP-M0-23; `PLANS/implementation/M0-FREEZE-D20-BATCH.md`): the document as on main is the frozen 1.0 contract. The 10 open decide-by-M0 ODs of §12 take their recorded default as the interim contract (D20 batch, F51 form "Interim (M0 freeze, 6 November 2026): …"; the default text is unchanged). Header: schema paths not yet created move to the "Planned schemas" row; the Version and Status rows say frozen, no longer draft. No section, ID, code or default changed |
| 1.0 | 7 November 2026 | §3.9.3 `binding_mac` renew clause for a destination that stores no checksum (an nv-stx destination): the renew `HEAD` checks `size` and `dest_version_id` against the accepted receipt and the new MAC uses that receipt's `sha256`, content is proved by the §3.11 readback, a mismatch rewrites the object, and the ETag is never a checksum; follows #1006's `DestinationProfile` (owner: nv-stx5); [PROPOSED], clarified in place at 1.0 |
| 1.0 | 8 November 2026 | #1140 (q40 B; owner nv-stx5 approved, 7 November 2026): §3.7.4 family `0x1A` ReadLease (SEAM-03 R20) is excluded: ephemeral. It is not backed up and not restored, and promotion never recreates leases. Clarified in place at 1.0. [PROPOSED] |
<!-- nv-stx:seam-changelog end -->
