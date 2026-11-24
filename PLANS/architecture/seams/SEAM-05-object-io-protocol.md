# SEAM-05 Durable write, read and publication protocol

| Field | Value |
|---|---|
| Seam ID / slug / code | SEAM-05 / object-io-protocol / IO |
| Version | 1.0 (frozen at M0, 6 November 2026, D20 batch) |
| Status | Frozen at 1.0 (M0, 6 November 2026, D20 batch): [ARCH] items are architecture decisions; [PROPOSED] items are the frozen contract; a decision not yet taken carries its Interim default (§12) |
| Date | 4 November 2026 |
| Guarding skill | `.claude/skills/nv-stx-seam-object-io-protocol/SKILL.md` |
| nv-stx services and tools involved | **nv-stx-storage** (owner and executor: the kernel publication guards and the `nv-stx-object-io` engine run here, with the hosted providers CP-009..CP-017 and CP-019 that write records, stage manifests and commit). **nv-stx-lb** (originates every object operation through CP-021/CP-018, relays upload windows, issues final-validation permits, relays GET output, runs cuObject control and completion; never publishes). **nv-stx-kms** (called only when CP-011 encryption or a keyed deduplication secret is selected: DEK lease, wrap and unwrap; never called on the raw path). **nv-stx-agent and its built-in management host** (serves the management views and actions over IO state: upload and commit status, processing dispositions, maintenance jobs, protection status; drains the storage role before removal; resumes data service only after durability checks; supervises the separate CP-023 provider process `nv-stx-provider@cp-023`, reached by bounded typed dispatch outside the host's failure boundary, which consumes `metering.evidence` outbox events). **nv-stx-console** (distributes the provider packages that implement this seam; has no role in, and must stay outside, the durability path). **nv-stx-verifier** (admits the devices and service identities whose workers may hold IO capabilities; not called per request). **Extension host and isolated plugin workers** (hook positions in the PUT/GET sequence, required receipts, derived-output proposals; CP-016/CP-017 planners as trusted providers). **nv-stxctl** (operator views and maintenance/disposition commands through the management API; has no publish or receipt verb). **nv-stx-plugin and the PDK MCP adapter** (named failpoints at publication phases, causal traces of the phases, real S3 scenarios). Third parties: TiKV/PD (commit transactions through CP-019), XFS and the Linux block layer (durable records through CP-014), NVIDIA DOCA/NIXL/cuObject (EC arithmetic, AES-GCM, LZ4 decompression, payload transport through CP-012/CP-015), HAProxy (TCP forwarding only, outside the durability path) |
| Owning crates | `crates/nv-stx-object-io/` (protocol engine; owner). The guard and lifetime functions this seam specifies live in `crates/nv-stx-kernel/` modules `kernel::publication`, `kernel::protection::pins` and `kernel::authority::capability` (SEAM-01 §3.5), tagged `SEAM-05` (placement of those modules: OD-IO-01) |
| Consuming crates/services | `services/nv-stx-storage/`, `services/nv-stx-lb/`, `services/nv-stx-agent/`, `crates/nv-stx-extension-api/` (`HookDispatcher`, `PublicationSink`), `crates/nv-stx-extension/`, `crates/nv-stx-plugin-sdk/`, `crates/nv-stx-s3/`, `crates/nv-stx-rpc/`, `crates/nv-stx-testkit/`, `providers/cp-013-placement/`, `providers/cp-014-xfs-store/`, `providers/cp-015-nvidia-transport/`, `providers/cp-018-authz/`, `providers/cp-019-tikv-metadata/`, `providers/cp-021-s3/`, the CP-009/010/011/012/016/017/005 provider crates (paths as SEAM-01 fixes them), `plugins/cp-007-validator/`, `plugins/cp-008-derived-output/`, `tools/nv-stxctl/`, `tools/nv-stx-plugin/`, `tools/pdk-mcp/` |
| Machine-readable schemas | `schemas/errors/io.v1.toml` (SEAM-20 §3.4 registry fragment) |
| Planned schemas (created with the code that first needs them) | `schemas/records/io-write-context.v0.1.schema.json`, `schemas/records/io-staged-candidate.v0.1.schema.json`, `schemas/records/io-manifest.v0.1.schema.json` (logical manifest root/page/extent; byte encoding in SEAM-03/SEAM-04), `schemas/records/io-protection-receipt.v0.1.schema.json`, `schemas/records/io-release-decision.v0.1.schema.json`, `schemas/records/io-maintenance-proposal.v0.1.schema.json`, `schemas/records/io-outbox-events.v0.1.schema.json` (payloads; envelope in SEAM-03), `schemas/rpc/io-capability.v0.1.schema.json` (only the `IoCapabilityFields` payload of SEAM-14 `CapBody.io`; header, body and tag are SEAM-14 `schemas/rpc/auz/capability.v1.json`), `schemas/records/io-state-machines.v0.1.json` (write, multipart and maintenance transition tables used by property tests), golden fixtures under `schemas/records/fixtures/io/` (all to be created) |
| Architecture sources | MVP §1 (L12-L47), §2 (L70-L72), §3 (L103, L155-L177, L218-L236), §4 (L288-L341), §5 (L353-L377), §6 (L434-L500), §7 (L504-L570), §8 (L578-L584), §9 (L586-L614), §10 (L615-L657, L746-L752), §11 (L756-L812), §12 (L824-L973), §13 (L985-L989), §14 (L1005-L1013), §16 (L1103-L1137), §17 (L1197-L1206), §18 (L1229-L1342), §20 (L1435-L1550), §21 (L1560-L1584), §22 (L1605-L1661), §23 (L1688, L1764); MKT §1-§10, §11-§14, §16, §17; CPD §1-§6; PDE §2, §5-§7; ADMIN §4-§9; COV §2, §4; CONF §1, §5.2, §8, §12, §14, §15; NVI §2-§4; PCFG §4-§5; DIST §2.1, §5; CHECK preamble, reviewed areas and anchor tables; FPC §2, §4-§5; FUTURE-FEATURES FF-004, FF-005; FUTURE-AI-DATA-CENTER-PLAN §4; AI-DATA-FACTORY-FEATURE-GAPS §3.4 |

## 1 Purpose and boundary

This seam is the ordered protocol by which an object operation becomes a durable, published, readable
version, and by which a published version is read back. It is the contract between the kernel (which
owns the meaning of "durable" and "published") and the providers, hooks and services that do the work.

What crosses this seam:

| Crossing | From → to | Owned here |
|---|---|---|
| Canonical object operations (PUT, UploadPart, UploadPartCopy, Complete/Abort/Create multipart, COPY, metadata replacement, DELETE, GET, HEAD, derived-output, restore and import publication) | CP-021 normalized operation (SEAM-07) → IO engine | Phase sequence, state machines, outcomes |
| Pinned write and read contexts | Kernel → providers and hooks | Field set, pinning rules |
| Ingest windows, final-validation permit semantics | nv-stx-lb → nv-stx-storage | What the permit must bind before publication (message SEAM-08 §3.14; matcher SEAM-09 §3.10) |
| Transform pipeline position and selection | IO engine → CP-009/010/011/014 | Order, selection, fallback ban, reuse compatibility |
| Protection placement validation and durability receipts | CP-013/CP-014/CP-012 → kernel | When a write counts as durable; receipt aggregation |
| Manifest staging (logical content) | IO engine → CP-019/CP-014 | Logical root/page/extent schema (bytes in SEAM-03/SEAM-04) |
| Validation gates, release decision | Hooks (SEAM-16) → kernel | Hook positions, aggregation, publication profiles |
| Publication (commit) transaction | Kernel → CP-019 | Guard set and effect set |
| Acknowledgment | Kernel → nv-stx-lb → client | Ack rule per profile |
| Read resolution, read pins, capabilities, decode order | Kernel → execution worker → nv-stx-lb or client | Read phases and guarantees |
| Pins, leases, reachability, abandoned stages, crash recovery | Kernel ↔ CP-017, CP-005 | Pin kinds, crash-state reconciliation |
| Maintenance plan/apply (repair, rebuild, rebalance, compaction, conversion, scrub, reclamation) | CP-016/CP-017 `MaintenancePlanner` → kernel | Proposal, validation, apply, retire, reclaim protocol |

Explicit non-goals (owned by the neighbour named):

| Topic | Owner |
|---|---|
| Identity types and their encodings (tenant, namespace, bucket, key, generation, upload, manifest, record handles), `RequestContext`, profile types | SEAM-02 DM |
| TiKV key bytes, value schemas, transaction API, outbox envelope, quota/usage records | SEAM-03 MD |
| Record/segment framing bytes (including the record header `staging_lease_id`), representation tag bytes, `EncodedStore` trait, fsync/flush rules, `DurabilityReceipt` | SEAM-04 PF |
| `ProtectionPolicy`, `ProtectionPolicyRef`, `DomainLevel`, protection-policy catalogue and feasibility | SEAM-11 TOP |
| `FinalValidationPermit` message, fields and authentication; LB⇄storage envelopes | SEAM-08 RPC (matcher: SEAM-09 TR) |
| Writer-lock lifecycle, Object Lock retention/legal hold rules, fencing counters, epochs, `FreshnessProvider`, clock policy | SEAM-06 LK |
| S3 wire semantics: headers, ETag/checksum algorithms, versionId strings, error XML, single-PUT limit | SEAM-07 S3 |
| LB⇄storage and storage⇄storage message envelopes and codecs | SEAM-08 RPC |
| Buffers, registered memory, DMA completion/fencing, RDMA/IPC transports | SEAM-09 TR |
| Placement algorithm, rack tags, worker selection and scoring | SEAM-11 TOP |
| Authorization decisions, policy generations, capability issuance keys | SEAM-14 AUZ |
| DEK, envelope and lease operations | SEAM-15 KEY |
| Hook descriptors, worker RPC, receipt signing, `JobCoordinator`, provider trait signatures | SEAM-16 EXT |
| Error taxonomy and S3/HTTP mapping tables | SEAM-20 ERR |
| Quota reservation records and admission/backpressure | SEAM-21 ADM |
| Backup checkpoints, backup pins, restore staging domain | SEAM-24 BAK |

## 2 Parties and responsibilities

| Party | Role in this seam | Must | Must not |
|---|---|---|---|
| `nv-stx-storage`: kernel (`nv-stx-kernel` SEAM-05 modules) | Final authority for publication, guards, pins, capabilities and buffer lifetimes | Pin the write context; validate placement and receipts; evaluate the full guard set inside the commit transaction; own the ack decision; fence stale owners; recheck reachability/pins before any reclaim; define authorized transitions, preconditions, fencing and publication/outbox semantics [ARCH] (MVP §20 L1435-L1438; MKT §1 L35; §3 L129; §9 L425) | Delegate durability meaning, guard evaluation or deletion authority to a provider or plugin [ARCH] (MVP §11 L756; §20 L1496) |
| `nv-stx-storage`: IO engine (`nv-stx-object-io`) | Sequencer for write, read, multipart, COPY, DELETE, recovery and maintenance phases | Drive providers in the fixed order; persist crash states; reconcile ambiguity by `CommitId`; emit IO outbox events | Run any plugin callback while the commit transaction is open [ARCH] (MVP §9 L596) |
| `nv-stx-storage`: trusted data-path providers (CP-009 dedup, CP-010 codec, CP-011 crypto, CP-012 EC, CP-013 placement, CP-014 XFS, CP-015 transport, CP-019 metadata) | Do the work behind typed in-process calls | Return receipts bound to operation, scope and generation; fail explicitly; fsync before issuing durability receipts [ARCH] (MVP §20 L1440; §5 L377) | Redefine what a durable acknowledgement means; fall back to raw/none/weaker protection [ARCH] (MVP §20 L1496; §11 L756) |
| `nv-stx-storage`: maintenance planners (CP-016 scrub/repair/rebalance, CP-017 GC/compaction) | Propose maintenance and reclamation | Name exact generations; use the same scoped interfaces as foreground I/O [ARCH] (MVP §10 L746; §17 L1199) | Delete, drop the last valid protection set, or redefine rack identity [ARCH] (CPD §4 L156-L157) |
| `nv-stx-lb` (hosts CP-021 and CP-018 evaluation, placement-hint cache, relay) | Originates operations, relays bytes, issues final-validation permits, returns responses | Validate SigV4 and complete body framing/signatures/checksums/trailers before issuing a permit; return S3 success only after a `Committed` result; reconcile by `CommitId` on ambiguity [ARCH] (MVP §12 L954, L971) | Hold durable object, multipart or lock state; publish; issue durability receipts; open a metadata write transaction [ARCH] (MVP §1 L34; §12 L854) and [PROPOSED] (INV-IO-43); bind S3 requests, multipart operations or object ownership to itself through telemetry shard assignments [ARCH] (MVP §12 L824) |
| `nv-stx-kms` | Key authority for selected encryption/dedup secrets | Serve DEK lease/wrap/unwrap through SEAM-15 for records whose plan selects encryption | Be called on the raw path: no payload KMS call when encryption is `none` [ARCH] (MVP §10 L631; MKT §9 L483) |
| `nv-stx-agent` + built-in management host | Management routes over IO state; role lifecycle | Serve upload/commit status, processing dispositions and maintenance jobs through kernel guards [ARCH] (COV §2 L42; ADMIN §9.2 L287, §9.3 L299); drain the storage role before removal [ARCH] (MVP §3 L218); resume data service only after admission, durability and readiness checks [ARCH] (ADMIN §9.7 L366) | Offer an arbitrary publish or receipt-creation API; let a status edit fabricate a verdict or remove retention [ARCH] (COV §2 L42; ADMIN §9.2 L287) |
| `nv-stx-provider@cp-023` (separate provider process reached by bounded typed dispatch [ARCH] (CPD §1 L45; ADMIN §1.1 L44)) | Billing and metering consumer of IO outbox events | Consume `metering.evidence` idempotently, outside the commit, while the kernel keeps identity, limit reservations, publication and audit guards [ARCH] (ADMIN §7 L233, L239; CPD §4 L163) | Read object content or change IO state |
| `nv-stx-console` (headless registry/distribution, PDK console backend; name: [PROPOSED] decision, named by product owner 31 Oct 2026) | Distributes provider packages; shows traces in the PDK | Stay outside the data durability and availability path [ARCH] (MVP §16 L1169) | Appear in any PUT/GET/commit sequence |
| `nv-stx-verifier` (name: [PROPOSED] decision, named by product owner 31 Oct 2026) | Device and service admission | Admit the device and service identity of every worker before it may receive IO capabilities; admit replacement cards before they rejoin allocation [ARCH] (MVP §17 L1202) | Be called per request or per chunk |
| Extension host (`nv-stx-extension`) and isolated plugin workers (e.g. CP-007, CP-008) | Hooks at the positions in §3.13; derived output through `OutputWriter` | Interact with storage only through proposals and scoped object operations; return bounded results before the commit transaction opens; stage derived output as a proposal [ARCH] (MVP §3 L103; MKT §9 L405-L412, L432) | Publish directly, veto an acknowledged PUT, replace authorization/durability enforcement, or run inside the commit [ARCH] (MKT §6 L201-L202; ADMIN §5 L176) |
| CP-005 backup provider | Reads the outbox and snapshot through the kernel-issued checkpoint ticket; the kernel owns source pins and accepted checkpoint state [ARCH] (MVP §14 L997) | Construct barrier evidence for the kernel to accept [ARCH] (MVP §14 L997; CPD §3 L123) | Hold or release source pins itself; cause IO to discard source data still needed by an unfinished checkpoint [ARCH] (MVP §14 L997, L1007) |
| `nv-stxctl` | Remote/local CLI over the management API | Show crash/commit state, maintenance progress, protection status | Expose a publish, receipt-forge or raw delete verb [ARCH] (COV §2 L42; §4 L117) |
| `nv-stx-plugin` and `tools/pdk-mcp` | Developer test/trace/fault tooling | Trigger named failpoints only on owned resources; show phase traces; distinguish crash after persistence from crash after commit [ARCH] (PDE §6 L131; PDE §5 L121) | Fabricate receipts or rewrite the database to make a test pass [ARCH] (PDE §6 L131) |
| TiKV/PD (via CP-019) | Commit transactions, staged records, outbox | Provide transactional commit with conflict detection; the exact client/server releases are pinned in M0, and transaction conflicts/retries, ambiguous commit resolution and pessimistic locking are proven in M1 [ARCH] (MVP §6 L383-L395; CPD §4 L159) | Be reached by anything except the CP-019 broker [ARCH] (MVP §6 L387) |
| XFS and Linux block layer (via CP-014) | Durable record storage | Honour fsync/fdatasync/directory sync/device flush semantics as qualified [ARCH] (MVP §5 L377) | Be treated as durable on direct I/O completion alone [ARCH] (MVP §5 L377) |
| NVIDIA DOCA, NIXL, cuObject (via CP-012/CP-015 and SEAM-10) | EC arithmetic, AES-GCM, LZ4 decompression, payload movement | Return bounded status; never cause a false publication [ARCH] (MVP §18 L1333) | Own placement or commit durability [ARCH] (NVI §2 L101) |
| HAProxy | TCP round-robin front end | Forward connections only | Hold object state or appear in the durability path [ARCH] (MVP §3 L161; §12 L828) |
| S3 clients (standard SDKs, cuObject clients) | Request originators | Retry ambiguous writes as new requests | Be trusted for namespace, scope or completion claims [ARCH] (MVP §12 L874, L954) |

## 3 Contract

### 3.1 Vocabulary

| Term | Meaning |
|---|---|
| Candidate | The not-yet-published bytes, records, manifest and metadata of one publication attempt, identified by a `CommitId` [PROPOSED] |
| Publication | The commit transaction that makes a candidate the version at a head, or records a delete marker or version deletion [ARCH] (MVP §6 L496) |
| Internal generation | Fresh immutable identity of one published version, distinct from the public S3 `versionId` [ARCH] (MVP §6 L494) |
| Record | Immutable framed unit stored by CP-014 with explicit representation tags (SEAM-04) [ARCH] (MVP §5 L375) |
| Protection set | The replicas or EC fragments of one record or stripe that together satisfy the protection policy [ARCH] (MVP §11 L756-L772) |
| Durability receipt | CP-014 assertion that one record copy or fragment is past the qualified flush boundary [ARCH] (MVP §9 L595; CPD §4 L154) |
| Protection receipt | Kernel aggregate proving a full protection set is durable and placed per policy [PROPOSED] |
| Validation receipt | Hook result bound to the exact candidate (detail SEAM-16) [ARCH] (MKT §7 L263) |
| Release decision | Kernel record of the required-receipt set, receipts and resulting release state [ARCH] (MKT §6 L226) |
| Pin | A reachability claim that blocks reclamation (read, staging, upload, reuse, backup, maintenance) [ARCH] (MVP §10 L748-L750; §17 L1205) |
| Final-validation permit | LB statement that a relayed body validated completely, bound to length and digest [ARCH] (MVP §12 L954) |

### 3.2 Responsibility split on the data path

| Step | Kernel guard (`nv-stx-kernel`) | Sequencing (`nv-stx-object-io`) | Provider work | Plugin hook (detail SEAM-16) |
|---|---|---|---|---|
| Admission | Endpoint/namespace/principal binding, quota and staging reservation, generation pinning [ARCH] (MVP §9 L592) | Allocate `CommitId`; adopt a PUT's token-bound generation (minted by the nv-stx-lb kernel, §3.5; 0.5), allocate one for every other publication; build `WriteContext` | CP-021 verifies request, CP-018 evaluates policy | `put.admit`, `mutation.admit` |
| Ingest | Buffer ownership and lifetime [ARCH] (MVP §20 L1438) | Window accounting, digest | CP-013 selects worker, CP-015 receives bytes | `put.inspect` |
| Transform | Namespace/domain, key-use and reuse-compatibility enforcement [ARCH] (MVP §9 L594) | Fixed-order driver | CP-014 framing or CP-009 chunking, CP-010, CP-011 | none |
| Protect | Placement validation, receipt validation, no weaker fallback [ARCH] (MVP §11 L756) | Fan-out, receipt aggregation, manifest staging | CP-013 proposes, CP-014 persists, CP-012 encodes | none |
| Validate | Required-receipt aggregation [ARCH] (MVP §20 L1509) | Gate ordering, permit matching | none | `object.validate`, `object.pre-publish` |
| Publish | Guard set and atomic effects in one transaction (`object.commit-check`) [ARCH] (MKT §6 L201) | Build the transaction, retry on conflict | CP-019 executes the transaction | none (forbidden) |
| Acknowledge | Ack rule per publication profile [ARCH] (MVP §9 L597) | Return outcome to nv-stx-lb | none | `object.committed` (after, asynchronous) |
| Read | Version resolution, release check, capability issuance, pin [ARCH] (MVP §9 L605, L613) | Range planning, source choice per window, decode order | CP-019 resolve, CP-013 score, CP-014 read, CP-012 reconstruct, CP-010/011 decode, CP-015 transfer | `get.admit`, `get.prepare`, `get.inspect`, `get.completed` |
| Maintain | Reachability, pins, generation fences, safe replacement/deletion [ARCH] (MVP §20 L1474) | Plan/apply executor | CP-016/CP-017 propose; CP-014/CP-012 move data | none |

### 3.3 Crate layout and seam tags

[PROPOSED] layout (SEAM-01 may refine with a rationale):

```text
crates/nv-stx-object-io/
  Cargo.toml          [package.metadata.nv-stx]
                      seams-owned    = ["SEAM-05"]
                      seams-consumed = ["SEAM-02","SEAM-03","SEAM-04","SEAM-06","SEAM-07","SEAM-08",
                                        "SEAM-09","SEAM-11","SEAM-14","SEAM-15","SEAM-16","SEAM-18",
                                        "SEAM-20","SEAM-21","SEAM-24"]
  src/lib.rs          pub const SEAM_VERSION: &str = "0.1"; IoStep (§3.8)
  src/ops.rs          IoOperation adapter from nv-stx-s3 normalized operations
  src/context.rs      WriteContext, ReadContext, pinning
  src/write/          admit.rs ingest.rs transform.rs protect.rs stage.rs validate.rs publish.rs ack.rs
  src/multipart.rs    upload and part state machines, completion
  src/copy.rs         COPY, UploadPartCopy, metadata replacement
  src/delete.rs       DELETE, delete markers, per-object DeleteObjects
  src/read/           resolve.rs plan.rs fetch.rs verify_decode.rs emit.rs
  src/receipts.rs     ProtectionReceipt aggregation, RequiredReceiptSet, ReleaseDecision
  src/recovery.rs     crash-state reconciler, abandoned-stage sweep, CommitId reconciliation
  src/maintenance.rs  MaintenancePlanner plan/apply executor
  src/outbox.rs       IO event kinds and payloads (envelope SEAM-03)
  src/failpoints.rs   named failpoints (compiled only with the `dev-failpoints` feature)
crates/nv-stx-kernel/src/publication.rs            guard set G1..G13, commit-check, ack rule   (SEAM-05; kernel::publication)
crates/nv-stx-kernel/src/protection/pins.rs        pin registry, reuse-pin handshake           (SEAM-05; kernel::protection::pins)
crates/nv-stx-kernel/src/authority/capability.rs   IO checks on SEAM-14 capabilities (§3.22)    (SEAM-05, SEAM-14; kernel::authority::capability)
```

[PROPOSED] Dependency direction: `nv-stx-object-io` depends on trait crates only (`nv-stx-kernel`,
`nv-stx-types`, `nv-stx-errors`, `nv-stx-metadata`, `nv-stx-encoded-store`, `nv-stx-locks`,
`nv-stx-admission`, `nv-stx-transport`, `nv-stx-topology`, `nv-stx-kms-client`, `nv-stx-telemetry`,
`nv-stx-extension-api`) and
never on a provider crate; services wire providers in. `nv-stx-object-io` calls hooks only through
`HookDispatcher`, and the extension broker publishes derived output only through `PublicationSink`. Both
traits live in `nv-stx-extension-api` (SEAM-16 §3, OD-EXT-01 (a)). Neither L4 crate depends on the other;
`nv-stx-storage` wires the implementations at start-up (SEAM-01 §3.3). Restore and import publication is
kernel-driven (`PublishRestore`/`PublishImport`, SEAM-24); no provider links `nv-stx-object-io`. Every
enforcement point carries a comment of the form `// SEAM-05 INV-IO-05: no plugin call inside commit`.

### 3.4 Canonical operations handled

```rust
/// Input to the IO engine. Built by the kernel from a CP-021 normalized operation (SEAM-07)
/// or from an internal route; never built from untrusted headers.
pub enum IoOperation {
    PutObject(PutRequest),
    CreateMultipartUpload(CreateMpuRequest),
    UploadPart(UploadPartRequest),
    UploadPartCopy(UploadPartCopyRequest),
    CompleteMultipartUpload(CompleteMpuRequest),
    AbortMultipartUpload(AbortMpuRequest),
    CopyObject(CopyRequest),               // includes metadata replacement (copy to same key, REPLACE)
    DeleteObject(DeleteRequest),           // key (marker/tombstone) or exact version
    MutateVersionMetadata(MetaMutation),   // tags / rich metadata on an existing version (§3.20)
    GetObject(GetRequest),                 // ranges and conditional GET
    HeadObject(HeadRequest),
    PublishDerivedOutput(DerivedOutputProposal), // OutputWriter::finish_output proposal (SEAM-16)
    PublishRestore(RestorePublication),          // one SEAM-24 §3.15.1 step 2 promotion batch (below)
    PublishImport(ImportPublication),            // operator-directed import (CONF §15.3; SEAM-24 §3.16 I5-I6)
}

/// One restore promotion batch: staged keys move from MD domain class 0x31 to 0x30 in one transaction.
/// Fields, guards (version collision, protection never reduced, owner fields, locks recovery-blocked) and
/// idempotency are SEAM-24 §3.15.1 step 2's; IO executes the batch and owns no further field.
pub struct RestorePublication {
    pub restore_id: RestoreId,           // SEAM-02 kind 0x0083
    pub stage_generation: u64,           // fences stale staging writers (SEAM-24 §3.14.2)
    pub batch_index: u32,                // idempotency: (restore_id, stage_generation, batch_index)
    pub keys: BoundedVec<StagedKeyRef, 256>, // ≤ 256 keys: the SEAM-03 §3.8 transaction bound
}
```

| Operation | Data path | Creates generation | Commit transaction | Source |
|---|---|---|---|---|
| PutObject | yes | yes | yes | [ARCH] (MVP §9 L590-L597) |
| CreateMultipartUpload | no | no | yes (upload record, profile pin) | [ARCH] (MVP §7 L511; MKT §6 L237) |
| UploadPart | yes | no (part generation) | yes (part record) | [ARCH] (MVP §9 L599) |
| UploadPartCopy | source read + write | no (part generation) | yes | [ARCH] (MVP §9 L599; §12 L916) |
| CompleteMultipartUpload | no payload movement | yes | yes | [ARCH] (MVP §9 L599; §12 L916) |
| AbortMultipartUpload | no | no | yes | [ARCH] (MVP §9 L599) |
| CopyObject | source read + write, or reference reuse | yes | yes | [ARCH] (MVP §7 L528; §9 L590) |
| DeleteObject | no | yes for a delete marker or tombstone | yes | [ARCH] (MVP §6 L473; §7 L548) and [PROPOSED] §3.19 |
| DeleteObjects (≤1,000 keys) | no | per key | one per key | [ARCH] (MVP §7 L522); authoritative per-object mutation processing [ARCH] (CPD §2 L79); represented as per-object `DeleteObject` operations [PROPOSED] |
| GetObject / HeadObject | read | no | no (consistent read) | [ARCH] (MVP §9 L605) |
| PublishDerivedOutput / Import | write | yes (import: new IDs and generations, SEAM-24 §3.16 I5) | yes, same final gates as PUT | [ARCH] (MVP §9 L599; MKT §6 L237; MVP §4 L347) |
| PublishRestore | staged records already written by CP-005 (no payload movement in the batch) | no: `InternalGenerationId` and `PublicVersionId` are preserved (SEAM-24 §3.14.3, OD-BAK-10); the new access and fencing generation is namespace-level (SEAM-06 §3.17; SEAM-24 §3.15.1 steps 5-6) | yes: one SEAM-24 promotion batch per transaction, with the version-collision check and the other applicable guards of SEAM-24 §3.15.1 step 2 | [ARCH] restore retains ownership and retention state and issues a new access/fencing generation (MVP §6 L466); never restarts a timer (MVP §7 L556); same applicable guards (MVP §9 L599); identity preservation [PROPOSED] (SEAM-24 OD-BAK-10) |

ListObjects, ListParts and ListMultipartUploads are SEAM-03/SEAM-07 operations; IO defines only what is
visible to them: committed versions, delete markers, and initiated (not aborted/completed) uploads with
their committed parts. Staged candidates are never visible [ARCH] (MVP §9 L595).

### 3.5 Identities used by the protocol

| Name | Type and size | Owner | Assigned | Notes |
|---|---|---|---|---|
| `CommitId` | SEAM-02 `Id128`, kind `cm` (0x0006), 16 B | DM type; IO semantics | W1 by the executing kernel | One publication attempt; persisted in the staged candidate and in the committed version record; the reconciliation key for ambiguous outcomes [ARCH] (MVP §9 L597: "recover using the upload/commit ID") |
| `InternalGenerationId` | SEAM-02 type (`Id128`, kind `gn`) | DM | PUT (0.5): minted by the nv-stx-lb kernel when it authorizes the PUT (SEAM-14 §3.15, INV-AUZ-64), bound by the PUT token and carried in SEAM-08 `PutTarget.generation` (INV-RPC-37); the storage kernel adopts it at W1 and never mints one for a PUT (INV-IO-54). Every other publication: W1, alongside `CommitId` [PROPOSED] (0.5; XO ruling X7 (a), 4 November 2026) | Never recycled, also for abandoned attempts [ARCH] (MVP §6 L494). IO relies on uniqueness only, never on numeric order (INV-IO-45). (0.5) Storage refuses a PUT generation that already names a committed version at the key (`IO_GENERATION_EXISTS`, §6); an abandoned attempt's generation is not detectable by storage, so its uniqueness rests on the nv-stx-lb kernel's ≥ 128-bit aws-lc-rs CSPRNG mint plus the PUT token's binding and expiry (XO ruling, 4 November 2026); storage-side detection of abandoned-attempt reuse: SEAM-03 OD-MD-34 |
| `VersionSeq` | u64 (`NonZeroU64`) | SEAM-02 | W6 | `head.last_version_seq + 1` inside the commit (SEAM-02 §3.4; SEAM-03 `ObjectHead.last_version_seq`, `ObjectVersion.version_seq`). Orders versions at a key; latest commit wins at head. Recovery ordering across keys derives from committed database timestamp/changefeed semantics [ARCH] (MVP §14 L1007) |
| `UploadId` | SEAM-02 type | DM | Create multipart | Replayable only inside its namespace [ARCH] (MVP §6 L450) |
| `PartAttempt` | `(UploadId, part_number: u16 in 1..=10_000, part_generation: u64)` | IO [PROPOSED] | UploadPart / UploadPartCopy | Part hooks identify upload, part generation and attempt [ARCH] (MVP §9 L599); `part_generation` increments on each replacement of the same part number [PROPOSED] |
| `ManifestId` | SEAM-02 type | DM | W4 | Fresh per publication [ARCH] (MVP §6 L494) |
| `RecordId` | opaque, SEAM-02/SEAM-04 | PF | W3 | Unique, namespace-owned [ARCH] (MVP §5 L375) |
| `ProtectionReceiptId`, `PinId`, `ProposalId` | `Id128` kinds from the SEAM-02 ID kind registry, requested by IO: `pt` 0x0024, `pn` 0x0025, `pp` 0x0026 (16 B, random) | DM type; IO semantics [PROPOSED] | at creation | Opaque, namespace-scoped. The protection receipt kind is named `ProtectionReceiptId` so it never collides with the EXT-owned validation `ReceiptId` (SEAM-02 0x0046) |
| `ExecutionGeneration` | u64 | SEAM-08/SEAM-09 | worker start / reassignment | Bound into permits and capabilities [ARCH] (MVP §12 L954) |
| `RouteAttemptId` | SEAM-08 | RPC | per dispatch | Prevents loops and duplicate dispatch [ARCH] (MVP §12 L971) |

### 3.6 Pinned write context

At W1 the kernel pins everything a write depends on, so an in-flight operation never mixes settings
from two generations [ARCH] (MVP §9 L592; PCFG §4 L93).

```rust
pub struct WriteContext {
    pub request: RequestContextRef,              // SEAM-02: tenant, namespace, principal, profile id/version, op
    pub bucket_id: BucketId,
    pub object_key: ObjectKey,                   // exact S3 bytes, <= 1024 B
    pub commit_id: CommitId,
    pub generation: InternalGenerationId,        // PUT: adopted from the token-bound PutTarget.generation (lb-minted,
                                                 // never storage-minted, INV-IO-54); others: allocated at W1 (0.5)
    pub part: Option<PartAttempt>,
    // pinned generations
    pub policy_generation: PolicyGeneration,     // SEAM-14
    pub policy_guard_keys: GuardKeySet,          // generation keys the authz decision depended on (§3.14 G2)
    pub binding_set_generation: BindingSetGeneration, // bucket binding/hook plan (SEAM-02; OD-IO-22 (a))
    pub provider_profile_generation: ProviderProfileGeneration, // product-provider profile (SEAM-02 name; SEAM-03 family)
    pub config_generation: ConfigGeneration,     // validated typed configuration (PCFG §5)
    pub transform_plan: TransformPlan,           // §3.10, immutable for this write
    pub encryption_profile: BucketEncryptionProfileId, // creation-time; the record's mode may be `none` (SEAM-02)
    pub protection_policy: ProtectionPolicyRef,  // SEAM-11 {id, revision: u32} (§3.11)
    pub placement_generation: PlacementGeneration, // SEAM-11
    pub fence: FenceSet,                         // SEAM-06 §3.4: pinned at W1, rechecked at G1/G4/G11
    // admission
    pub quota_reservation: ReservationId,        // SEAM-21
    pub staging_budget_bytes: u64,
    // request semantics
    pub conditional: Conditional,                // If-Match / If-None-Match against head (SEAM-07)
    pub declared_length: Option<u64>,            // bytes
    pub requested_checksums: ChecksumSet,        // S3 checksum algorithms (SEAM-07)
    pub publication_profile: PublicationProfile, // §3.15
    pub deadline: Deadline,                      // SEAM-20 propagation
}
```

| Field | Type / unit | Source seam | Pinned because | Tag |
|---|---|---|---|---|
| `request` | `RequestContextRef` | DM | Trusted context derived from authenticated authority, never a header | [ARCH] (MVP §4 L333) |
| `policy_generation`, `policy_guard_keys` | u64 generation; set of MD keys | AUZ, MD | Recheck and conflict guard at commit | [ARCH] (MVP §6 L498; §9 L592) |
| `binding_set_generation` | `BindingSetGeneration` (u64; new SEAM-02 generation, the name SEAM-03 ObjectVersion already uses) | DM type, EXT semantics | Required-receipt set derives from it; recorded in the release decision | [ARCH] (MVP §9 L592; MKT §6 L226); type [PROPOSED] (OD-IO-22) |
| `provider_profile_generation` | u64 | MD | Package/pipeline validity recheck | [ARCH] (MVP §9 L592, L596) |
| `transform_plan` | `TransformPlan` | DM, EXT | Selected transforms resolved once per write | [ARCH] (MVP §9 L590) |
| `encryption_profile` | `BucketEncryptionProfileId` | DM | Creation-time contract; every bucket has a `BucketEncryptionProfile` record, whose mode may be `none` | [ARCH] (MVP §10 L655) |
| `protection_policy` | SEAM-11 `ProtectionPolicyRef { id, revision: u32 }` | TOP | No silent change of protection mid-write | [PROPOSED] |
| `placement_generation` | u64 | TOP | Persisted with receipts | [ARCH] (MVP §9 L592; §11 L810) |
| `fence` | `FenceSet` | LK | `Fenced`/`Reevaluate` outcomes per SEAM-06 §3.4: namespace epoch and writer fence mismatches fence the write; lock-policy and bucket lock-config generations are re-evaluated at publication. Stale owners cannot publish | [ARCH] (MVP §7 L568; §9 L592, L596); `FenceSet` carrier [PROPOSED] (SEAM-06 §3.4) |
| `quota_reservation`, `staging_budget_bytes` | id; bytes | ADM | Reserve before accepting work | [ARCH] (MVP §6 L458) |
| `deadline` | monotonic instant | ERR | Bounded waits | [PROPOSED] |

[PROPOSED] Where a `FenceSet` member mirrors a `WriteContext` field (authorization policy generation,
placement generation, upload), the kernel fills both from the same W1 read, and they must be equal.

### 3.7 Durable write state machine

The architecture fixes five explicit crash states: reserved, data durable, manifest staged, committed
and abandoned [ARCH] (MVP §9 L601). The engine's in-memory phases sit between them [PROPOSED].

```mermaid
stateDiagram-v2
    [*] --> Admitting
    Admitting --> Reserved: quota+staging reserved, CommitId allocated, generation adopted (PUT) or allocated
    Admitting --> Rejected: authz/quota/protection/put.admit deny
    Reserved --> Receiving: worker selected
    Receiving --> Transforming: window received
    Transforming --> Protecting: records encoded
    Protecting --> DataDurable: all protection receipts for all records complete
    DataDurable --> ManifestStaged: manifest pages and receipts persisted (non-public)
    ManifestStaged --> Validating: permit matched
    Validating --> Publishing: required gates done, release decision built
    Publishing --> Committed: commit transaction succeeded
    Publishing --> ManifestStaged: retryable conflict (bounded)
    Publishing --> Ambiguous: commit outcome unknown
    Ambiguous --> Committed: reconcile finds version with CommitId
    Ambiguous --> Abandoned: reconcile CAS wins (no version)
    Receiving --> Abandoned: invalid stream / permit mismatch / lease lost
    Protecting --> Abandoned: protection unsatisfiable / provider failure
    Validating --> Abandoned: required gate deny or error
    Reserved --> Abandoned: lease expired
    DataDurable --> Abandoned: lease expired
    ManifestStaged --> Abandoned: lease expired
    Committed --> [*]: ack per profile
    Abandoned --> [*]: CP-017 reclaims unreferenced staging under kernel guards
    Rejected --> [*]
```

| Durable state | Persisted evidence [PROPOSED, OD-IO-03 (a)] | Meaning | Visible to readers |
|---|---|---|---|
| `Reserved` | Quota/staging reservation (SEAM-21) and a SEAM-03 `StagingLease` record (family `0x24`, keyed by `staging_id`) tagged with `CommitId`, generation, bucket and key | Capacity held; no data claimed durable | No |
| `DataDurable` | SEAM-04 records whose header `staging_lease_id` names the candidate's `StagingLease`, plus that `StagingLease` record (which links `staging_id` to `CommitId`) and the durability receipts for every copy/fragment | All required protection exists for the records written so far | No |
| `ManifestStaged` | The `StagingLease` record updated with manifest root, staged pages or, on the inline path, the inline manifest (≤ 16 extents, OD-IO-03 (a)), receipt references, lease and state | Complete candidate exists, not published | No |
| `Committed` | Version record with `CommitId`, head and `PublicationMarker` (outcome `Committed`) written in the same transaction | Published | Yes, subject to release state |
| `Abandoned` | The `Abandoned` outcome written by CAS at the candidate's exclusion key (below), then the `StagingLease` record marked abandoned | Will never publish; reclaimable once unreferenced | No |

Exclusion key [PROPOSED]: every candidate has one TiKV key that both its commit transaction and any
abandonment must write: the SEAM-03 `PublicationMarker` key (family `0x16`, keyed by the candidate's
`commit_id`). The commit transaction writes the marker with outcome `Committed`;
abandonment writes it with outcome `Abandoned` by compare-and-swap on absence. Because both outcomes write
the same key, CP-019 conflict detection lets exactly one succeed (INV-IO-44). SEAM-03 §3.6.2 defines
`outcome: Committed | Abandoned`; `Abandoned` is written only by CAS on absence and absence is never read as
commit (SEAM-03 INV-MD-60; OD-IO-19 closed with (a)). No marker is written into the object-version family, so
version listings never meet abandonment records.

Transition rules:

1. `Abandoned` and `Committed` are terminal and mutually exclusive for one `CommitId` (INV-IO-44) [PROPOSED].
2. Only the lease holder may move a candidate forward; lease loss stops the executor before W6 [ARCH]
   (MVP §7 L568: "cannot publish after ownership is lost") applied to staging leases [PROPOSED].
3. A failed attempt never reuses its `CommitId` or generation; a client retry is a new candidate
   [ARCH] (MVP §6 L494) and [PROPOSED].

### 3.8 Write sequence (PUT)

| Step | Actor | Action | Persisted | Failure outcome | Source |
|---|---|---|---|---|---|
| W1 Admit | nv-stx-lb (CP-021, CP-018), then storage kernel | Verify original request; evaluate policy; (0.5) the nv-stx-lb kernel mints the PUT's generation with its PUT token (SEAM-14 §3.15); validate endpoint/namespace/principal binding; enforce base ACL/lock rules; reserve quota and staging; allocate `CommitId`; adopt the token-bound generation (never allocate one for a PUT, INV-IO-54); refuse one naming a committed version at the key (a point read before `Accepted`, so nothing is staged for a write bound to fail; it costs one CP-019 read per PUT, and W6's E2 expected-absent write stays the authoritative refusal); pin `WriteContext`; run enabled bounded `put.admit` before expensive content. Residual risk (XO ruling, 4 November 2026): only a committed version is detected; an abandoned attempt's generation rests on the lb's ≥ 128-bit aws-lc-rs CSPRNG mint plus the PUT token's binding and expiry (storage-side detection: SEAM-03 OD-MD-34) | `Reserved` | Explicit S3 error; no data received; (0.5) `IO_GENERATION_EXISTS` for a generation that names a committed version | [ARCH] (MVP §9 L592; MKT §6 L230); generation source [PROPOSED] (0.5; XO ruling X7 (a)) |
| W2 Ingest | nv-stx-lb, CP-013, CP-015 | Select ingestion worker with rack-local PUT policy and required capabilities, scoring estimated time to durable success (ingress, transforms, required replica/EC writes, publication); a compute-only rack selects the best eligible remote worker with no invented rack-local target; receive bytes in bounded windows into broker-owned buffers; `put.inspect` sees only granted logical windows; compute running length and digest | none (buffers) | Abandon; RDMA completion is not durability | [ARCH] (MVP §9 L593; §12 L826, L906-L914; §22 L1635) |
| W3 Transform | storage kernel, CP-014/009/010/011 | Frame or chunk; dedup if selected; compress if selected; encrypt if selected; kernel enforces domain/key-use/reuse compatibility | none | Explicit error, no fallback | [ARCH] (MVP §9 L594; §10 L624-L631) |
| W4 Protect and stage | CP-013, CP-014, CP-012, kernel | CP-013 proposes destinations; kernel validates; CP-014 writes copies (local and remote) and returns receipts after the qualified flush boundary; reuse requires current protection plus a reclamation pin; persist staged manifest and receipts without exposing the candidate | `DataDurable`, `ManifestStaged` | Admission failure or abandon; never weaker protection | [ARCH] (MVP §9 L595; §11 L756, L770) |
| W5 Validate | nv-stx-lb (permit), kernel, hooks | Complete transport/checksum validation including the LB permit; finish required `object.validate` and `object.pre-publish` outside the transaction; build release decision | release decision (in commit) | Abandon on deny/error per policy | [ARCH] (MVP §9 L596; MKT §6 L233) |
| W6 Publish | kernel via CP-019 | Recheck guard set G1..G13; atomically write version/head, retention, permitted metadata, inline indexes, processing state, outbox events | `Committed` | Conflict retry, precondition failure, or reconcile | [ARCH] (MVP §9 L596; §6 L496) |
| W7 Acknowledge | kernel → nv-stx-lb → client | Return success only under the declared profile; `object.committed` delivered after, at least once | none | Ambiguous → reconcile by `CommitId` | [ARCH] (MVP §9 L597; MKT §6 L235) |

W2..W4 are pipelined per bounded window; W5 is a barrier that requires the complete stream, all
protection receipts and all required gates before W6 [ARCH] (MVP §12 L914, L954; §18 L1231).

[PROPOSED] The step names are one enum, used as the `phase` attribute of the SEAM-18 §3.14 `io.*` spans and in
traces, failpoint names and management status (causal traces of each phase: PDE §5 L121):

```rust
/// crates/nv-stx-object-io/src/lib.rs. Write steps §3.8, read steps §3.21. Rendered as "W1".."R7".
#[repr(u8)]
pub enum IoStep {
    W1 = 1, W2 = 2, W3 = 3, W4 = 4, W5 = 5, W6 = 6, W7 = 7,       // admit, ingest, transform, protect+stage, validate, publish, acknowledge
    R1 = 11, R2 = 12, R3 = 13, R4 = 14, R5 = 15, R6 = 16, R7 = 17, // resolve, gates, pin+capability, schedule, fetch, verify+decode, emit
}
```

```mermaid
sequenceDiagram
    autonumber
    participant C as S3 client
    participant L as nv-stx-lb (CP-021/CP-018)
    participant K as nv-stx-storage kernel + IO engine
    participant H as Hook workers (EXT)
    participant P as Providers (CP-013/014/009-011)
    participant R as Replica targets (CP-014 remote)
    participant M as CP-019 TiKV/PD
    C->>L: PUT (TLS, SigV4)
    L->>L: verify request, evaluate policy, mint generation + PUT token (SEAM-14 §3.15)
    L->>K: normalized PutObject + verified context + PutTarget.generation (SEAM-08)
    K->>M: reserve quota/staging, read generations (no publish)
    K->>H: put.admit (bounded, metadata only)
    H-->>K: continue / deny
    K->>K: allocate CommitId, adopt the token-bound generation, pin WriteContext (Reserved)
    loop bounded windows
        L->>K: window (local IPC or RDMA relay)
        K->>H: put.inspect (granted window, optional)
        K->>P: frame or chunk, then dedup, compress, encrypt if selected
        P->>K: placement proposal (CP-013)
        K->>K: validate placement (domains, generation)
        K->>P: write local copy (CP-014)
        K->>R: replica write + CapKind::ReplicaWrite capability (SEAM-08/09/14)
        P-->>K: durability receipt
        R-->>K: durability receipt
    end
    L->>L: body framing, length, streaming signatures, checksums, trailers OK
    L->>K: FinalValidationPermit(length, digest)
    K->>K: match permit to own stream, DataDurable to ManifestStaged
    K->>H: object.validate, object.pre-publish (outside transaction)
    H-->>K: receipts / proposals
    K->>M: commit transaction: guards G1..G13 + effects E1..E11
    M-->>K: committed
    K-->>L: Committed(version, etag, checksums)
    L-->>C: 200 OK
    K-)H: object.committed via outbox (at least once)
```

### 3.9 Ingest windows and the final-validation permit

[ARCH] For standard uploads relayed after TLS termination, nv-stx-lb issues an authenticated
final-validation permit only after complete body framing/length, applicable streaming signatures,
checksums and final trailers validate. It is bound to namespace, upload/part/commit ID, execution
generation, actual length and a digest of the received bytes. The worker independently matches its
received stream to the permit before part success or object publication; receiving the expected number
of windows is insufficient (MVP §12 L954).

[PROPOSED] Ownership: the permit message is SEAM-08 §3.14 (`nv_stx_rpc::FinalValidationPermit`,
`schemas/rpc/v1/exec.proto`), including its fields and authentication; the matching rule is SEAM-09 §3.10
(`crates/nv-stx-transport/src/permit.rs`); SEAM-08 OD-RPC-17 (decided) records the split. IO owns no permit
struct or schema; it owns only the binding requirements below and the rule that publication waits for a
matched permit (G12).

IO requires the permit to contain the following. The namespace, target, execution generation, actual length
and digest bindings are [ARCH] (MVP §12 L954); the other rows and the list form are [PROPOSED]:

| Must contain | IO requirement |
|---|---|
| tenant, namespace | Equal the candidate's `WriteContext.request` scope |
| `PermitTarget` | `Object { commit_id }` or `Part { commit_id, part: PartAttempt }` (SEAM-08 `target`: `Put{commit_id}` or `Part{upload_id, part_number, part_generation, commit_id}`) |
| execution generation | Equal the `ExecutionGeneration` of the stream that carried the windows |
| actual length | Logical payload bytes after transfer decoding |
| digest `{alg, bytes}` | Default SHA-256 over the logical bytes in order (OD-IO-04 = SEAM-08 OD-RPC-12) |
| `ValidatedChecks` | Every bit the request requires is set (vocabulary below, adopted by SEAM-08 `validated`) |
| content MD5 and client checksums | The values the LB verified (SEAM-07 algorithms) |
| issuer | The admitted nv-stx-lb instance (SEAM-08 `issuer`: instance reference + `instance_generation`) |
| authenticity | Verifiable after session loss, so reconcile can prove delivery (SEAM-08 `auth`, OD-RPC-08) |

No permit carries wall-clock issue or expiry times: deadlines cross the wire only as relative budgets
(SEAM-08 INV-RPC-27; SEAM-20 INV-ERR-19), and card clocks can be far off (the fsp01 card boots more than a year
behind). A permit not received within SEAM-08 §3.18 "Permit wait after last window" (relative, measured on the
worker's monotonic clock) abandons the candidate [PROPOSED].

```rust
/// Vocabulary of validated checks; SEAM-08 adopts it for the permit's `validated` bitset.
bitflags::bitflags! {
    pub struct ValidatedChecks: u16 {
        const FRAMING          = 1 << 0;   // transfer framing complete, no trailing garbage
        const LENGTH           = 1 << 1;   // declared length == actual length
        const STREAM_SIGNATURE = 1 << 2;   // every chunk signature in the chain (when applicable)
        const TRAILER          = 1 << 3;   // trailing headers and trailer signature (when applicable)
        const CHECKSUMS        = 1 << 4;   // client-supplied checksums (when supplied)
    }
}
```

| Rule | Tag |
|---|---|
| The storage worker computes the same digest and length over the bytes it received for this `CommitId`/`PartAttempt` and compares both with the permit before W6 or part success | [ARCH] (MVP §12 L954) |
| A permit for another namespace, commit, part generation or execution generation is rejected | [ARCH] (MVP §12 L954) |
| Loss of ingress before the permit leaves staged data only; the candidate is abandoned at lease expiry | [ARCH] (MVP §12 L954) |
| Permit delivered but outcome uncertain: reconcile the same `CommitId`; never replay blindly | [ARCH] (MVP §12 L954) |
| An invalid streaming upload is abandoned and never published, even if windows already reached a worker | [ARCH] (MVP §12 L952) |
| Direct cuObject uploads: the designated execution worker performs equivalent complete validation under nv-stx-lb's authenticated request authority; an empty HTTP control body proves nothing | [ARCH] (MVP §12 L954) |
| The whole object is never buffered to route or verify it | [ARCH] (MVP §12 L952) |
| Upload window size is a transport tunable (SEAM-09), independent of record size and multipart part size | [ARCH] (MVP §18 L1231) |
| A colocated execution role uses the same permit over local IPC | [ARCH] (MVP §12 L938) |
| Delivery paths: for standard-client PUT/UploadPart, nv-stx-lb terminates TLS, verifies applicable streaming signatures/checksums and relays bounded upload windows by RDMA; the worker transforms and durably places them | [ARCH] (MVP §12 L947) |
| cuObject success is returned only after all authorized payload transfers complete; a PUT additionally requires the full durability and publication protocol of this seam | [ARCH] (MVP §12 L926) |
| Never publish unvalidated payloads, acknowledge incomplete transfer/publication, or reuse a window while TLS/NIC/DMA still references it | [ARCH] (MVP §18 L1308) |
| When an nv-stx-lb member is lost, no other member inherits its TLS connection, in-progress permit or registered memory; another member can resolve committed upload/commit identities and process a safe client retry | [ARCH] (MVP §12 L854) |
| A permit that does not match is raised by the SEAM-09 matcher as `TR_PERMIT_MISMATCH` (RPC `PERMIT_MISMATCH`); the kernel then fails G12 and abandons the candidate | [ARCH] (MVP §12 L954); codes [PROPOSED] (SEAM-20 §3.6) |
| Permit validity is the relative SEAM-08 §3.18 wait on the worker's monotonic clock, never a wall-clock comparison between nodes. Capability lifetime follows SEAM-14 §3.15 verification step 4: a holder-relative TTL on the holder's monotonic clock from first sight, with a trusted-time check only when both issuer and holder have trusted time (SEAM-14 OD-AUZ-05 (b)); a capability that fails that check is invalid and its candidate goes to reconciliation, never to publication | [PROPOSED] (SEAM-14 §3.15, OD-AUZ-05; SEAM-08 OD-RPC-09) |

### 3.10 Transform pipeline position

[ARCH] Fixed order when selected (MVP §10 L624-L628):

```text
logical bytes -> bounded framing/chunking -> dedup if selected -> compression if selected
              -> encryption if selected -> replication or erasure coding -> durable XFS records
```

```rust
/// Resolved at W1 from the bucket's binding/transform configuration and creation-time
/// encryption profile; immutable for the write. Persisted selections are explicit.
pub struct TransformPlan {
    pub plan_generation: PipelineGeneration,  // SEAM-02: bucket transform pipeline (`/transform-profile`, ADMIN §4 L147)
    pub framing: FramingSpec,                // CP-014 baseline framing (record target bytes)
    pub dedup: Selection<DedupSpec>,         // CP-009
    pub compression: Selection<CodecSpec>,   // CP-010
    pub encryption: Selection<CryptoSpec>,   // CP-011 + KeyProvider (SEAM-15)
    pub protection: ProtectionPolicyRef,     // SEAM-11 §3.12 (§3.11)
}
// Uses `nv_stx_types::Selection<T>` (SEAM-02): never `Option<T>`; absence is an explicit, persisted `None`.
pub struct DedupSpec  { pub provider: ProviderRef, pub algorithm_version: u32, pub domain: SecurityDomainId }
pub struct CodecSpec  { pub provider: ProviderRef, pub codec: CodecId, pub codec_version: u32 }
pub struct CryptoSpec { pub provider: ProviderRef, pub suite: SuiteId, pub key_authority: KeyAuthorityRef,
                        pub domain: SecurityDomainId }
pub struct FramingSpec { pub record_target_bytes: u32 }  // default 1 MiB (OD-IO-07); bounded so every record's
                                                         // stored_length ≤ the pool's SEAM-04 max_record_payload
                                                         // (default 4 MiB, ≤ 16 MiB; SEAM-04 §3.8, §3.22)
```

| Rule | Tag |
|---|---|
| Only installed and selected transforms run; an empty plan (all `None`) needs no dummy or pass-through provider and dispatches directly to persistence (the cached empty hook plan for buckets without bindings is §3.13) | [ARCH] (MVP §1 L24; §9 L594; MKT §3 L125) |
| Encryption, compression and deduplication are independently selectable, including all three absent; all eight combinations are supported and configuration APIs never make any of them mandatory | [ARCH] (MVP §1 L47; §22 L1661; PCFG §1 L17; COV §2 L45) |
| BF3 DOCA Compress offers DEFLATE and LZ4 decompression only; the initial write path budgets Arm CPU time for LZ4 compression; BF4 compression support is queried and measured, never inferred | [ARCH] (MVP §2 L70) |
| DOCA EC and AES-GCM are memory-buffer operations, not a redundant storage system; stripe layout, padding, placement, durable acknowledgment and recovery stay with nv-stx (kernel plus providers) | [ARCH] (MVP §2 L72; §11 L770) |
| Installing a provider never selects it for any bucket; configuration selects it | [ARCH] (MKT §9 L418, L427; CPD §1 L55) |
| Without CP-009, CP-014 frames raw bytes into bounded uniquely identified records with checksums and no content lookup | [ARCH] (MVP §9 L594; MKT §1 L48) |
| Without CP-010, records are uncompressed with no codec invocation or dummy implementation; incompressible content under CP-010 is stored without expansion and its record says `compression=none` | [ARCH] (MVP §10 L635; CPD §4 L150) |
| With encryption `none`, no payload key call, DEK, envelope or key-cache entry | [ARCH] (MVP §5 L375; §9 L594) |
| With encryption selected, each newly encoded immutable record gets a fresh random DEK; stored ciphertext is never re-encrypted with an old key/nonce | [ARCH] (MVP §10 L637-L639) |
| A selected provider that is missing, incompatible or failing produces an explicit error; never `none`, raw, another algorithm or a weaker protection | [ARCH] (MVP §10 L619; §20 L1460; CPD §1 L55; ADMIN §5 L180; MKT §1 L48) |
| Persist `encryption=none` and `compression=none`; never interpret missing or unknown format metadata as `none` | [ARCH] (MVP §4 L339) |
| The kernel enforces namespace/domain, protection and key-use constraints; provider processing receipts cannot replace these guards | [ARCH] (MVP §9 L594) |
| Reads decode the representation recorded on each record, not current bucket defaults | [ARCH] (MVP §9 L605; §18 L1342) |
| Transforms are typed in-process provider calls on owned buffers; no per-chunk REST/RPC hop | [ARCH] (MVP §3 L177; CPD §5 L202) |
| Changing the encryption contract (including to or from `none`) uses a new bucket and ordinary COPY; IO offers no in-place re-encryption; operators may use the same approach for compression or other stored formats; a generic settings PATCH cannot bypass this; no automatic rewrapping or historical compatibility across providers | [ARCH] (MVP §10 L643, L655; §20 L1458; PCFG §4 L97; ADMIN §4 L147; CPD §4 L151, L162) |

Reuse compatibility check (deduplication candidates and metadata-only COPY): a candidate record is
reusable only when every row matches the destination's pinned values [ARCH] (MVP §10 L633; MKT §1 L50;
CPD §4 L149):

| Compared item | Must equal |
|---|---|
| Namespace | Destination namespace |
| Encryption profile / security domain | Destination profile, including both `none` |
| Retention domain | Compatible with destination retention |
| Compression selection and codec/version | Destination plan (`compression=none` never reuses a compressed record) |
| Encryption suite and key authority | Destination plan |
| Record encoding/format version | Supported and equal to the destination's pinned representation |
| Protection | Current protection satisfying the destination policy (else re-protect or fresh record, OD-IO-17) |
| Candidate content (dedup) | Independently verified before reuse using the private namespace fingerprint secret, length and algorithm version; a mismatch allocates a collision-disambiguated record; a noncryptographic checksum is never the sole identity [ARCH] (MVP §10 L633) |
| Key policy (metadata-only COPY) | Allows reuse of the protected chunks [ARCH] (MVP §7 L528) |

A mismatch allocates a fresh record through the selected pipeline; no historical scan, migration or
change blocker [ARCH] (MKT §1 L50).

### 3.11 Protection, placement validation and durability receipts

Policies are SEAM-11 §3.12 `ProtectionPolicy { scheme: ProtectionScheme, domain: DomainLevel,
max_slots_per_domain, label: PolicyLabel, .. }`, referenced as `ProtectionPolicyRef { id, revision: u32 }`;
IO declares no policy or domain type of its own. Mapping of the names this document used before:

| Earlier IO name | SEAM-11 form | Notes |
|---|---|---|
| `LocalDev { copies }` | `PolicyLabel::SingleDomainDevelopment` (catalogue `local-dev`, `Replicas{1..n}` on one node) | One physical failure domain; development only; never advertised as HA [ARCH] (MVP §11 L762) |
| `Replicated { replicas, domain }` | `ProtectionScheme::Replicas { copies }` with `domain` | Default for small objects, manifests and active ingestion: 3 copies [ARCH] (MVP §11 L772) |
| `ErasureCoded { k, m, domain, max_fragments_per_domain }` | `ProtectionScheme::Ec { k, m }` with `domain` and `max_slots_per_domain` | Initial 4+2 on six distinct nodes; M2 [ARCH] (MVP §11 L770; CPD §4 L152) |

Kernel validation of a CP-013 placement proposal, run before any target is written and again at W6
against current state [ARCH] (MVP §11 L756, L795, L808; CPD §4 L153):

1. Every target allocation is in an approved, active, writable pool owned by an admitted node, and the
   node's identity is not fenced [ARCH] (MVP §5 L367; §17 L1201).
2. Targets are on distinct servers; two mounts on one server never count as independent [ARCH] (MVP §5 L363).
3. The domain test is computed from current placement: for EC with `m` parity fragments, the loss of any
   advertised failure-domain set removes at most `m` fragments; replica policies keep a surviving copy
   and the separate metadata/PD quorum after the advertised failure; data redundancy never stands in for
   metadata quorum (the quorum check is SEAM-11/SEAM-03) [ARCH] (MVP §11 L768, L795).
4. Instances without valid site/rack/server tags are not counted as distinct domains; topology edits
   re-evaluate protection but never manufacture fault independence [ARCH] (MVP §11 L793, L810; ADMIN §9.3 L297).
5. The proposal's placement generation equals the current generation [ARCH] (MVP §11 L810).
6. The namespace capacity grant and repair reserve permit the allocation [ARCH] (MVP §5 L369; §6 L458).
7. If any check fails and no valid alternative exists, the write fails admission; it never falls back to
   same-rack or fewer copies while reporting full protection [ARCH] (MVP §11 L770, L808; §12 L914).

Durability receipt: the authoritative definition is SEAM-04 §3.16 (`DurabilityReceipt`). IO uses these of
its fields and derives the rest [PROPOSED]:

| IO need | SEAM-04 field or derivation | Use in IO |
|---|---|---|
| Ownership | `record_id`, `tenant`, `namespace`, `security_domain` | Ownership check |
| Candidate link | `staging_lease_id` (copied from the record header, SEAM-04 §3.8), linked to `CommitId` through the SEAM-03 `StagingLease` record | Ties the copy to its candidate for recovery |
| Node and server | `node`; the server, rack and site are derived from `node` through SEAM-11 inventory | Domain test, fencing check |
| Location | `locator` (pool, allocation, segment), `allocation_generation` | Fencing check, repair source |
| Placement and topology generation | Carried on the aggregate `ProtectionReceipt` below, not on each member | Persisted with receipts [ARCH] (MVP §11 L810) |
| Lengths | `logical_length`, `stored_length` | Manifest and EC padding [ARCH] (MVP §9 L609) |
| Checksums | `prefix_crc32c`, `payload_crc32c` | Read verification and scrub |
| Flush boundary | `flush_profile` + `qualification` (`DevelopmentOnly` rejected in production profiles) | Direct I/O alone is not durable [ARCH] (MVP §5 L377) |
| Provider and scope | `provider_digest`, `scope_capability`, `writer_epoch` | Provider receipts are bound to operation, scope and generation [ARCH] (MVP §20 L1440) |
| Authenticity of remote receipts | The authenticated SEAM-08 storage⇄storage session that carried the receipt | No separate receipt tag |

```rust
/// IO-owned aggregate: one per record (replicated) or per stripe (EC).
/// IO is the single definition; SEAM-04 references it (type housed in `nv-stx-encoded-store`, SEAM-01 §3.4).
pub struct ProtectionReceipt {
    pub schema_version: u16,                      // 1
    pub receipt_id: ProtectionReceiptId,
    pub subject: ProtectedSubject,                // Record(RecordId) | Stripe(EcGroupId)
    pub policy: ProtectionPolicyRef,              // SEAM-11 {id, revision: u32}
    pub topology_generation: TopologyGeneration,  // [ARCH] MVP §11 L810
    pub placement_generation: PlacementGeneration,
    pub layout: ProtectionLayout,
    pub members: SmallVec<[DurabilityReceiptRef; 6]>, // SEAM-04 DurabilityReceipt per copy/fragment
    pub coverage: DomainCoverage,                 // computed by the kernel from members
}
pub enum ProtectedSubject { Record(RecordId), Stripe(EcGroupId) }
pub enum ProtectionLayout {
    Replicas,
    Ec { k: u8, m: u8, matrix_version: u32,
         fragment_order: SmallVec<[RecordId; 6]>,
         logical_lengths_before_padding: SmallVec<[u64; 4]>,        // MVP §9 L609
         fragment_checksums: SmallVec<[RecordChecksumRef; 6]>,       // MVP §11 L772
         encryption_descriptors: Option<EncryptionDescriptorRef> },  // MVP §11 L772; None when encryption = none
}
```

| Rule | Tag |
|---|---|
| A record counts as durable only when its protection receipt has every required member and the domain test passes | [ARCH] (MVP §11 L770; §12 L914) |
| A fresh 4+2 stripe is acknowledged at its intended protection only after all six fragments are durable on independent nodes and publication succeeds | [ARCH] (MVP §11 L770) |
| An NVMe write-back tier acknowledges only after required replicas or fragments are durable; destaging to HDD preserves protection | [ARCH] (MVP §5 L365) |
| No rack-local copy is acknowledged with cross-rack redundancy deferred to a background task | [ARCH] (MVP §12 L914) |
| Ingestion placement and durability placement are separate; no extra local copy is made to satisfy routing | [ARCH] (MVP §12 L914) |
| Three-node profile after one node loss: strict three-copy writes pause until capacity returns; IO reports this as a retryable admission failure | [ARCH] (MVP §11 L764); error form [PROPOSED] |
| Single-node development uses the SEAM-11 `local-dev` policy (`PolicyLabel::SingleDomainDevelopment`); receipts record coverage of one failure domain; extra processes never fabricate replicas or EC domains | [ARCH] (MVP §3 L232) |
| Default: three replicas for small objects, manifests and active ingestion; 4+2 EC added for suitable larger immutable chunks or sealed groups in M2 (eligibility threshold OD-IO-23) | [ARCH] (MVP §11 L772; CPD §6 L249) |
| Insufficient healthy failure domains cause admission failure, never a silent durability reduction | [ARCH] (MVP §11 L770) |
| Four-or-more-node profile: three complete copies on three healthy nodes; spare capacity restores write protection after one node loss | [ARCH] (MVP §11 L765) |
| A separately selected node-only policy (SEAM-11 `PolicyLabel::NodeOnly`, `domain = DomainLevel::Server`) is labelled as such and never reported as rack protection | [ARCH] (MVP §11 L808) |
| The EC layout persists coding matrix/version, fragment order, lengths before padding, checksums and encryption descriptors | [ARCH] (MVP §11 L772; §9 L609) |
| Actual EC/quorum policies can require more than two racks; deployments size racks from the policy, not from illustrations | [ARCH] (MVP §3 L155; §11 L804) |
| Required provider failure makes the operation unavailable or invokes an explicitly qualified alternate provider with the same guarantees; protection is never skipped | [ARCH] (MVP §20 L1448) |
| No configuration scope can weaken an inherited floor or a mandatory protection requirement | [ARCH] (ADMIN §6 L208) |
| `EncodedStore`/XFS provider: raw storage needs no optional-transform installation; the kernel owns publish/ack policy and validates record/replica/generation context; the provider's actual flush and fault behaviour stays trusted and tested | [ARCH] (MKT §9 L428) |

### 3.12 Manifest staging (logical schema)

[ARCH] Large objects have paged immutable manifests mapping logical ranges to records; no manifest has
to fit in one database value or transaction (MVP §5 L375). Manifests and chunk references are staged
incrementally under upload leases (MVP §6 L496). The byte encoding is SEAM-03 (TiKV values) and SEAM-04
(when a page is stored as a protected record); the logical content is:

```rust
pub struct ManifestRoot {
    pub format_version: u16,
    pub manifest_id: ManifestId,
    pub tenant_id: TenantId, pub namespace_id: NamespaceId, pub bucket_id: BucketId,
    pub generation: InternalGenerationId,
    pub commit_id: CommitId,
    pub logical_length: u64,                 // checked u64 (MVP §8 L582)
    pub kind: ManifestKind,
    pub page_extent_bound: u32,              // max entries per page (default <= 509, SEAM-04 32 KiB page; OD-IO-08)
    pub pages: PageIndex,                    // inline refs or an index page chain
    pub object_checksums: ObjectChecksums,   // as accepted; algorithms per SEAM-07
}
pub enum ManifestKind {
    Simple,
    /// Completion references part manifests; payloads are not moved (MVP §12 L916).
    MultipartAssembly { parts: Vec<PartRef> },   // <= 10,000 entries, paged if large
}
pub struct PartRef {
    pub part: PartAttempt, pub part_manifest: ManifestId,
    pub logical_offset: u64, pub logical_length: u64, pub part_checksums: ChecksumSet,
}
pub struct PageRef { pub page_number: u32, pub first_logical_offset: u64, pub page_digest: [u8; 32] }
pub struct ExtentRef {
    pub logical_offset: u64,                 // within the object
    pub logical_length: u64,                 // <= record logical length (u64, as SEAM-03 ManifestPage)
    pub record: RecordId,
    pub record_logical_offset: u64,          // slice start inside the record's logical bytes
    pub protection: ProtectionReceiptRef,    // replica set or stripe + generation
    pub representation: RepresentationTagRef,// planning copy; the record header is authoritative
    pub record_checksum: RecordChecksumRef,
}
```

| Rule | Tag |
|---|---|
| Manifest pages are immutable once staged; a publication never rewrites another generation's pages | [ARCH] (MVP §5 L375; §6 L476, L494) |
| Extents are contiguous and non-overlapping; `sum(logical_length) == root.logical_length`, checked with u64 arithmetic | [PROPOSED] (from MVP §8 L582) |
| When encryption is selected, manifest pages and fragment placement metadata are independently authenticated | [ARCH] (MVP §10 L639) |
| The manifest separately authenticates the object/version/range-to-record mapping so same-namespace reuse is safe | [ARCH] (MVP §4 L339; CONF §5.2 L194) |
| Manifests, GET, repair and reclamation resolve record IDs without the optional dedup index | [ARCH] (MVP §23 L1764) |
| Page and extent bounds never become object limits | [ARCH] (MVP §8 L582) |

Byte homes of the logical fields [PROPOSED] (IO defines meaning only; bytes are SEAM-03/SEAM-04):

| Logical field | Byte home |
|---|---|
| `manifest_id`, `pages` (`PageIndex`, `PageRef`) | SEAM-04 §3.13 root and interior pages (interior entry: `child_page_number`, `logical_start`, `logical_end`, `child_sha256`); the root reference is SEAM-03 `ObjectVersion.manifest_root` `{manifest_id, page_count, root_digest, format_version}` |
| `ExtentRef` | SEAM-04 §3.13 leaf entries (64 B: `logical_offset`, `logical_length`, `record_id`, `record_logical_offset`, `record_logical_length`, `record_kind`); `protection`, `representation` and `record_checksum` are resolved by `record_id` through the SEAM-03 RecordDirectory and the SEAM-04 record header, not stored in the entry |
| `commit_id`, `logical_length`, `object_checksums` | SEAM-03 `ObjectVersion` (`commit_id`, `logical_length`, `checksums`) |
| `generation`, `tenant_id`, `namespace_id`, `bucket_id` | SEAM-03 `ObjectVersion.generation` and key prefix; tenant and namespace are also in the SEAM-04 page header |
| `MultipartAssembly.parts` | SEAM-04 §3.13 part-manifest entries of an `ASSEMBLY` manifest, each referencing a part's own manifest by `manifest_id` and root digest (no extent is copied); part number, part generation and checksums in SEAM-03 `MultipartPart` (`0x31`) |
| `page_extent_bound` | Not persisted; ≤ 509 entries follows from the SEAM-04 32 KiB page (128 B header, 64 B entries, 4 B CRC) |

**Pipeline digest (0.3)** [PROPOSED]. SEAM-03 requires `ObjectVersion.representation.pipeline_digest`: alg 1, which
is SHA-256, with 32 bytes (SEAM-03 §3.6.2 representation row). IO defines its input, which is the bucket's pinned
transform selection at publication (SEAM-02 §3.13 `BucketContext`). The digest is SHA-256 over these, concatenated:
1. the 19-byte label `"nv-stx/pipeline/v1\0"`;
2. `pipeline_generation` (u64);
3. the DM-CBE of `deduplication` (`Selection<DedupSelection>`);
4. the DM-CBE of `compression` (`Selection<CodecSelection>`);
5. the DM-CBE of `encryption` (`BucketEncryptionSummary`: profile ID, mode, security domain);
6. `record_format_version` (u16).

Two versions share a digest exactly when they were published under the same pinned pipeline, so a reuse or GET
planner can compare one value. The bucket name, bucket ID and generation are not inputs. The function is
`nv_stx_object_io::pipeline::digest::pipeline_digest` (INV-IO-53, CT-IO-58). For a bucket with no transforms and
encryption `none`, at pipeline generation 1, profile `[0x0E; 16]`, security domain `[0x0F; 16]` and
`record_format_version` 1, the input is 67 bytes and the digest is
`358fa5741531a7db3104902914feadf56a0f9a8eecf8b6679e500228f9f48a14`.

**Permit verdict (0.3)** [PROPOSED]. SEAM-08 0.6 §3.6 rule 14 (a) requires the worker's verified-permit verdict to be
durable before any publication step. Its logical content is
`PermitVerdict { commit_id: CommitId, permit_id: [u8; 16], actual_len: u64, digest: [u8; 32] }`, the values the
worker matched (INV-IO-19, INV-IO-20).
- **Byte home:** the SEAM-03 StagingLease (`0x24`) body, when that body is defined.
- **Walking skeleton until then:** it has no StagingLease record (WP-D0-13 S2b-2, B7), so it publishes in the same
  request that verified the permit. A crash before the commit leaves no recorded verdict, and SEAM-08 rule 14 (b)
  then abandons the candidate (`NotCommitted` only after fencing). Nothing is ever published by re-verifying.

### 3.13 Validation gates, hook positions and release decision

Hook descriptors, worker RPC, receipt signing and failure policies are SEAM-16. IO owns the positions
and what the kernel does with the results.

[ARCH] Three execution paths exist: bounded synchronous metadata decisions that never read the object
body; admission validation before publication or through an explicit quarantine workflow; asynchronous
processing driven by durable events after the storage commit (MKT §1 L39-L41). The bucket's immutable
pipeline plan is resolved after core authentication and endpoint/namespace binding and runs identically
for direct, load-balanced, HTTPS and accelerated requests (MKT §6 L192).

| Hook | Position | Synchronous | Kernel use of result | Source |
|---|---|---|---|---|
| `put.admit` | W1, after authn/authz, before body | yes, bounded | Continue / deny / require a supported processing profile; cannot widen permission | [ARCH] (MKT §6 L196) |
| `put.inspect` | W2, per granted logical window after transport validation | streaming | Incremental observations; no final clean verdict without coverage | [ARCH] (MKT §6 L197) |
| `multipart.initiated` / `multipart.part-ready` | Create; after a part is staged | per declaration | Private state; cannot publish the assembled object | [ARCH] (MKT §6 L198) |
| `object.validate` | W5, exact complete candidate (ordered multipart assembly, COPY destination) | yes in validate-before-publication | Allow / deny / indeterminate receipt with coverage | [ARCH] (MKT §6 L199) |
| `object.pre-publish` | W5, after validation receipts, before the transaction opens | yes | Bounded checks or proposed custom metadata, rechecked by the kernel | [ARCH] (MKT §6 L200) |
| `object.commit-check` | W6, inside the transaction | core code only | Guard set §3.14 | [ARCH] (MKT §6 L201) |
| `object.committed` | After W6, outbox | no, at least once | Cannot reverse an acknowledged PUT | [ARCH] (MKT §6 L202) |
| `mutation.admit` | Before DELETE, tag/metadata mutation, COPY | yes, opt-in | Continue or add a restriction; COPY also passes destination PUT gates | [ARCH] (MKT §6 L210) |
| `get.admit` | R2, after authn, version resolution and ACL | yes | Continue or restrict; completes before plaintext release or direct RDMA authority | [ARCH] (MKT §6 L203) |
| `get.prepare` | R2 | yes | Advisory prefetch/placement hints | [ARCH] (MKT §6 L204) |
| `get.represent` | Only for an explicitly selected derived view | yes | Separately identified output with its own validators | [ARCH] (MKT §6 L205) |
| `get.inspect` | R6, after integrity checks, before emission | streaming | Cannot retract emitted bytes; whole-object gates need a prior receipt or full staging | [ARCH] (MKT §6 L206) |
| `get.completed` | R7 | asynchronous | Observed outcome only; never on an RDMA completion thread | [ARCH] (MKT §6 L207) |
| `upload.aborted` / `request.failed` / `job.cancelled` | After abort/failure | per declaration | Advisory; core cleanup never depends on it | [ARCH] (MKT §6 L211) |

```rust
pub struct RequiredReceiptSet {
    pub binding_set_generation: BindingSetGeneration, // bucket hook-plan generation (SEAM-02; OD-IO-22 (a))
    pub gates: Vec<RequiredGate>,               // (binding_id, hook, gate_id), ordered by owner DAG
}
pub enum Verdict { Allow, Deny, Indeterminate, Error }
/// Evidence states named by the architecture (MKT §7 L259); kept separate from the access decision.
pub enum EvidenceState { Pending, Clean, Malicious, Indeterminate, Error, Expired }
/// Access/release decision (separate from evidence, MKT §7 L259); variant set [PROPOSED].
pub enum ReleaseState { Released, Pending, Denied, Indeterminate, Error, Expired }
pub struct ReleaseDecision {
    pub required: RequiredReceiptSet,
    pub receipts: Vec<ValidationReceiptRef>,    // SEAM-16 receipts bound to the exact candidate
    pub evidence: EvidenceState,                // aggregate over required receipts
    pub profile: PublicationProfile,
    pub state: ReleaseState,
}
```

| Rule | Tag |
|---|---|
| Every required gate must Allow for the exact candidate; one success cannot release a candidate while another required gate is pending, denied or revoked | [ARCH] (MVP §20 L1509; MKT §14 L679) |
| The release decision records the required-receipt set and the pipeline generation (here `binding_set_generation`) | [ARCH] (MKT §6 L226) |
| A receipt is reused only when exact bytes, required metadata, coverage, namespace, policy and engine versions match | [ARCH] (MKT §6 L237) |
| Required validation that is cancelled cannot be silently bypassed | [ARCH] (MKT §4 L161) |
| An enabled required hook with no admitted runtime rejects or queues per its declared policy; it never disappears from the pipeline | [ARCH] (CONF §14 L557) |
| A successful plugin result cannot override a denied core operation | [ARCH] (CPD §3 L135) |
| With no enabled binding the request uses a cached empty plan | [ARCH] (MKT §12 L600) |
| Lock, namespace, integrity and selected-pipeline checks remain mandatory with every bucket plugin disabled | [ARCH] (MKT §6 L247) |
| A required gate cannot silently fail open; an optional observer may declare skip-on-timeout, which grants no security permission | [ARCH] (MKT §6 L226) |
| A stale nv-stx-lb or nv-stx-storage cache refreshes or rejects when its policy generation cannot authorize the action; it never bypasses a newly enabled gate | [ARCH] (MKT §16 L716) |
| Newly admitted operations use the new owner-selected pipeline generation; existing candidates and committed versions keep their recorded validation/release obligations until an authorized disposition resolves them | [ARCH] (MKT §4 L163) |
| Metadata-only hooks and asynchronous observers keep the eligible direct payload path: no body copy or extra relay solely to invoke a hook | [ARCH] (MVP §20 L1519; MKT §12 L601) |
| A disposition runs the kernel state machine, retention and all-required-receipts rules; no API can forge a scanner verdict or bypass a required gate | [ARCH] (MKT §9 L334; ADMIN §9.2 L287) |
| License expiry may stop new plugin work but never bypasses a required gate, revokes object keys, deletes retained outputs or adds a licensing dependency to core storage | [ARCH] (MKT §13 L669) |

### 3.14 Publication (commit) transaction

The commit is one small CP-019 transaction executed by kernel code with no plugin RPC or arbitrary code
while it is open [ARCH] (MVP §9 L596; MKT §6 L201, §9 L432).

Guard set, all evaluated inside the transaction:

| ID | Guard | Owner of rule | Error on failure (SEAM-20 class) | Source |
|---|---|---|---|---|
| G1 | Namespace and tenant ownership verified (missing, inconsistent or stale ownership rejects); `namespace_epoch` current, old epochs rejected | DM, LK | `IO_FENCED` | [ARCH] (MVP §6 L413; §7 L568; §12 L973) |
| G2 | Current authority: the principal's decision still holds at the current policy generation; the generation keys in `policy_guard_keys` participate in a conflict-detecting guard (not a snapshot read) | AUZ, MD | `IO_AUTHZ_CHANGED` | [ARCH] (MVP §6 L498; §9 L596) |
| G3 | Conditional head (If-Match / If-None-Match) against the current head | S3 | `IO_PRECONDITION_FAILED` | [ARCH] (MVP §9 L596, L601) |
| G4 | Writer lock: when a lock or lock policy applies, active state, matching owner/session and current fencing counter | LK | `IO_FENCED` | [ARCH] (MVP §7 L568) |
| G5 | Package/pipeline validity: binding and provider-profile generations still admitted, not revoked | EXT, MD | `IO_PIPELINE_REVOKED` | [ARCH] (MVP §9 L596) |
| G6 | Complete required-receipt set, each valid for the exact candidate | EXT, IO | `IO_VALIDATION_INCOMPLETE` | [ARCH] (MVP §9 L596) |
| G7 | Release state consistent with the publication profile | IO | `IO_VALIDATION_DENIED` | [ARCH] (MVP §9 L596-L597) |
| G8 | Durability: every extent has a complete protection receipt; no member from a fenced node; placement generation current or revalidated | IO, TOP | `IO_PROTECTION_INVALID` | [ARCH] (MVP §9 L596; §11 L756) |
| G9 | Reuse pins (dedup or metadata-only COPY) still valid: chunk live generation unchanged and not retiring | IO, MD | `IO_REUSE_LOST` (internal: re-encode) | [ARCH] (MVP §9 L595; §10 L750) |
| G10 | Quota reservation present and sufficient | ADM | `IO_QUOTA` | [ARCH] (MVP §6 L458) |
| G11 | Retention: effective bucket defaults and explicit settings resolved for atomic application; for deletions, current protection through the LK protocol | LK | `IO_RETENTION_PROTECTED` | [ARCH] (MVP §7 L550) |
| G12 | Transport validation: permit matched by the SEAM-09 matcher (or direct-path equivalent); (alg 2, SEAM-08 bit 18) the permit's `actual_len` equals the engine's own length and its CRC-32C equals the worker's received CRC-32C, the combine of the window CRC-32Cs it verified (`PutReady::verdict_crc32c`) | IO, TR | `TR_PERMIT_MISMATCH` (RPC `PERMIT_MISMATCH`) | [ARCH] (MVP §12 L954) |
| G13 | Candidate is `ManifestStaged`, held by this executor's lease generation, and its exclusion key (§3.7) carries no abandonment marker; the transaction writes the exclusion key so a concurrent abandonment conflicts | IO | `IO_CANDIDATE_ABANDONED` | [PROPOSED] |

Effects, written atomically by the same transaction:

| ID | Effect | Record family (bytes in SEAM-03) | Source |
|---|---|---|---|
| E1 | Object head: current generation, deletion state, manifest root; `VersionSeq` (`last_version_seq + 1`) [PROPOSED] | Object head | [ARCH] (MVP §6 L473, L496) |
| E2 | Version record: public versionId mapping, length, checksums, permitted metadata, manifest root, retention mode/date, legal hold, lock generation; `CommitId` [PROPOSED]; (0.5) written expected-absent: the version key ends in the generation (SEAM-03 §3.4), and the write inserts only if no version is at that key, so a generation that already names a committed version fails `IO_GENERATION_EXISTS` and never overwrites it (below) | Object version and retention (SEAM-03 ObjectVersion `0x11`) | [ARCH] (MVP §6 L474; §7 L550); expected-absent [PROPOSED] (0.5) |
| E3 | Inline manifest page(s) when within the inline bound (OD-IO-03, OD-IO-08) | Manifest page | [PROPOSED] |
| E4 | Required inline indexes, visible together with the version | Metadata index | [ARCH] (MVP §6 L496; §7 L524) |
| E5 | Processing state, release decision and receipt references, including the version's release state in the version release row (all-zero `binding_id`, `binding_gen = 0`, SEAM-03 §3.6.7), never in the version record | Processing state and receipts (SEAM-03 ProcessingState `0x81`) | [ARCH] (MKT §6 L234; MVP §6 L484: processing release state); release row [PROPOSED] (SEAM-03 §3.6.7) |
| E6 | Scoped outbox events (§3.28): lifecycle class, `routing.invalidate`, `metering.evidence` and, when required, `audit.required` | Mutation outbox | [ARCH] (MVP §9 L596; §12 L886; §15 L1067) |
| E7 | Staged candidate released or removed (its `StagingLease` never stores `Committed`; the `PublicationMarker` and version record prove the commit) | `StagingLease` (`0x24`, OD-IO-03 (a)) | [PROPOSED] |
| E8 | Quota reservation → committed usage | Quota and usage | [ARCH] (MVP §6 L458) |
| E9 | Reuse pins → durable references; staging lease released | SEAM-03 RecordDirectory `0x22` (with RecordPin `0x23`; the optional CP-009 FingerprintIndex `0x21` is never needed to resolve a reference) / `StagingLease` | [ARCH] (MVP §9 L595; §10 L748); record directory distinct from the optional dedup index (MVP §23 L1764; SEAM-03 OD-MD-20) |
| E10 | Previous head generation marked superseded (kept while pinned; not exposed as an S3 version where the API forbids it) | Object version | [ARCH] (MVP §6 L494) |
| E11 | Mandatory audit capture for the mutation (`audit.required` outbox event, SEAM-18 path T1; OD-IO-18, closed 0.2). For a publication the event is SEAM-18 `io.object.published` (0x00020001, A1, namespace stream, 0.6), whose `details` (`IoObjectPublished`: `commit_id`, `internal_generation`, `public_version_id`, `version_seq`) this seam owns | Outbox / audit spool | [ARCH] (MVP §20 L1438; MKT §3 L129); kind and details [PROPOSED] |

[PROPOSED] (0.6; X10 rulings, 5 November 2026) **E11 is required in every namespace.** MVP §20 L1438 names "mandatory
audit capture for the mutation", so a publication's audit is `required = true` in every namespace, and no namespace
policy, bucket setting or binding can turn it off. That is the whole rule: the audit decision does not depend on a
policy read, so it races no policy change and needs no SEAM-03 change, and each publication writes one
`audit.required` outbox row. A per-namespace audit rule is owed (§12, "Owed: per-namespace publication audit") and
must be decided before any switch that disables mutation audit exists. The failure half (INV-IO-48): the E11 row is
written in the W6 transaction under SEAM-03's namespace outbox budget, and a full budget refuses the transaction with
`MD_OUTBOX_BACKPRESSURE` (SEAM-03 INV-MD-32: mandatory outbox rows are never dropped to make room). The publication
then does not commit, nothing is published, and no success or `AuditRef` is returned; the client sees SEAM-03's
`SlowDown`/503 mapping (CT-IO-61). A committed publication's `AuditRef` is the T1 outbox position of its E11 row,
returned in SEAM-08 `AuditEvidence.persisted` (CT-IO-62).

[PROPOSED] (#1760, as built; `crates/nv-stx-object-io/src/pipeline/publication.rs` `null_version_of`,
`superseded_null`, `build_over`) **E1's `null_version` follows the bucket's versioning.** A PUT's W6 transaction sets
SEAM-03 `ObjectHead.null_version` by the BucketRecord `versioning` it read under the fence in the same transaction,
with no second read:
- **Unversioned:** the new generation.
- **Enabled:** the old head's `null_version`, carried unchanged (empty when there is no head or it has none), so a new
  version never becomes the null version.
- **Suspended:** the new generation. The previous null version, when the old head names one (16 bytes) and it is not
  the new generation, gets one `Superseded` `gc.handoff` event in the same emit (the single handoff event ID: at most
  one candidate per publication). The old current version, when it is another generation, stays readable.
- An absent bucket record or a `versioning` value this build does not know keeps the earlier behaviour (the new
  generation) and hands nothing over. An Unversioned overwrite still hands over the replaced current generation.
  Multipart Complete, which serves Unversioned buckets only, keeps the Unversioned rule.

[PROPOSED] (0.5; XO ruling X7 (a), 4 November 2026) **The E2 expected-absent precondition.** It refuses with its own
code, so it works as a commit-time guard, evaluated inside the transaction like G1..G13; it is stated with E2 and not
numbered G14, so the G1..G13 set its neighbours cite stays unchanged. Its rules:
- **Own commit first.** A version at the generation whose `commit_id` equals the candidate's own `CommitId` is the
  attempt's own commit (an ambiguous earlier attempt that did commit). It goes to the INV-IO-21/22 reconcile by
  `CommitId`, never to `IO_GENERATION_EXISTS`, so a misclassified own commit is never reported as a 500 and a security
  event (INV-IO-54).
- **Deterministic, not a conflict.** Any other version at the generation ends the attempt in `IO_GENERATION_EXISTS` on
  the first evaluation. A CP-019 `MD_CONFLICT` on that key (a concurrent insert) is retried under INV-IO-52 like any
  guard-key conflict, and the re-read ends in `IO_GENERATION_EXISTS`, never `IO_PUBLISH_CONFLICT` (503) or 412.
- **Why no SEAM-08 negotiation.** §5 makes a new guard a major change needing SEAM-08 capability negotiation before
  any node uses it. None is needed here: no release has published a PUT (main's nv-stx-storage serves no `nvrpc/1`
  PUT; SEAM-08 0.10 §5), so no node runs the old rule, and the document change is the pre-freeze minor 0.5.
- **Who makes the change.** Today's publication path writes the version with a plain put; X5-b2 makes the W6 version
  write `get_for_update` then `put_if_revision(.., None)` (SEAM-03 `GuardedTxn`).

```rust
// Illustrative only: method names belong to SEAM-03 (MetadataAuthority) and SEAM-06 (locks).
pub fn publish(k: &Kernel, md: &dyn MetadataAuthority, c: &StagedCandidate) -> Result<Committed, IoError> {
    let decision = k.release_decision(c)?;                  // built before the transaction (W5)
    for attempt in 0..=PUBLISH_CONFLICT_RETRIES {            // default 3 (OD-IO-14)
        let mut tx = md.begin_publication(&c.ctx.request.scope())?;
        // SEAM-05 INV-IO-05: no plugin call between begin_publication() and commit()
        tx.guard_exclusion_key(c.exclusion_key(), c.lease_generation)?;              // G13 (writes the key)
        tx.guard_generations(&c.ctx.policy_guard_keys, c.ctx.policy_generation)?;           // G2
        let head = tx.read_head_for_update(c.ctx.bucket_id, &c.ctx.object_key)?;
        k.check_conditional(&c.ctx.conditional, &head)?;                                    // G3
        k.locks().check_publish(&mut tx, &c.ctx.fence, &c.presented_tokens)?;               // G1,G4 (SEAM-06 §3.4, §3.9)
        k.check_pipeline(&mut tx, c.ctx.binding_set_generation, c.ctx.provider_profile_generation)?; // G5
        k.check_receipts(&decision, &c.candidate_ref())?;                                   // G6,G7
        k.check_protection(&mut tx, &c.protection_receipts, c.ctx.placement_generation)?;   // G8
        k.check_reuse_pins(&mut tx, &c.reuse_pins)?;                                        // G9
        k.admission().commit_reservation(&mut tx, c.ctx.quota_reservation)?;                // G10, E8
        let retention = k.locks().effective_retention(&mut tx, &c.ctx)?;                    // G11
        k.check_permit(&c.permit_match)?;                                                   // G12
        tx.write_version_and_head(&c.version_record(retention), &head)?;                    // E1,E2,E10
        tx.write_inline_manifest(&c.inline_pages)?;                                         // E3
        tx.write_indexes(&c.indexes)?;                                                      // E4
        tx.write_processing_state(&decision)?;                     // E5, incl. version release row (0x81, zero binding)
        tx.append_outbox(&c.events())?;                                                     // E6,E11
        tx.finish_candidate(c.ctx.commit_id)?;                                              // E7,E9
        let fctx = c.freshness_commit_context(&tx);    // generations guarded above (SEAM-06 §3.16)
        k.freshness().before_commit(&fctx)?;           // trusted core code, baseline performs no I/O (INV-IO-05)
        match tx.commit() {
            Ok(seq) => return Ok(Committed { seq, generation: c.ctx.generation }), // seq: VersionSeq
            // A conflict may be on any guard key (head, policy stripe, quota, marker); every attempt
            // re-reads the head and re-evaluates G1..G13, so only G3 itself yields PreconditionFailed.
            Err(e) if e.is_conflict() && attempt < PUBLISH_CONFLICT_RETRIES => continue,
            Err(e) if e.is_conflict() => return Err(IoError::PublishConflict),
            Err(e) if e.is_ambiguous() => return Err(IoError::CommitAmbiguous(c.ctx.commit_id)),
            Err(e) => return Err(e.into()),
        }
    }
    Err(IoError::PublishConflict)
}
```

| Rule | Tag |
|---|---|
| The number of keys written is bounded independently of object size; publishing a multi-terabyte object never needs millions of keys | [ARCH] (MVP §6 L496) |
| [PROPOSED] design target: at most 64 keys plus one per declared inline index (OD-IO-08); the TiKV transaction-size limit is measured with CP-019 in M0 and proven in M1, not assumed here | [PROPOSED] |
| Concurrent writes to one key serialize at the publication point; the later commit becomes head | [ARCH] (MVP §9 L601) |
| The mechanism for the G2 shared conflict guard (pessimistic lock, guard-key write or other) is selected and prototyped with CP-019 in M0 and proven in M1, when CP-019 qualification covers conflicts/retries, ambiguous commits and pessimistic locking (OD-IO-05); it must defeat write skew with an ACL revocation | [ARCH] (MVP §6 L395, L498; CPD §4 L159) |
| A transaction conflict is never reported as a precondition failure: each bounded retry re-reads the head and re-evaluates G1..G13. IO owns this retry loop and does not mark the publication builder broker-idempotent, so SEAM-03 broker retries do not nest inside it | [PROPOSED] |
| Policy advice (for example a `RuntimePolicyAdvisor`) runs outside the metadata transaction; final authority is checked at this commit/release boundary | [ARCH] (NVI §3 L129) |
| Successful mutations are visible to subsequent GET/HEAD/LIST on any node | [ARCH] (MVP §6 L500) |
| On metadata quorum loss, publication stops; it never falls back | [ARCH] (MVP §6 L500; §12 L969) |
| `FreshnessProvider::before_commit(FreshnessCommitContext)` is called inside the open commit transaction after G1..G13 pass and immediately before `tx.commit()`; `before_acknowledge` after `Committed` and before W7; `authorize_read` after R1 resolution and before R3 capability issue (SEAM-06 §3.16; SEAM-03 §3.8). The hooks carry object/lock/key-policy generations; the baseline uses existing quorum/fencing and no external witness. The baseline provider performs no I/O, so INV-IO-05 holds | [ARCH] (MVP §4 L341); positions [PROPOSED] |

### 3.15 Acknowledgment and publication profiles

```rust
pub enum PublicationProfile {
    /// Default ordinary mode, including when no binding is enabled (empty required set).
    ValidateBeforePublication,
    /// Explicitly selected: ack means durable and committed with explicit Pending/Denied release state.
    StoreThenQuarantine,
    /// Normal publication; processing follows asynchronously; not advertised as malware prevention.
    ObserveAsync,
}
```

| Profile | S3 success means | Ordinary reads allowed | Release state at commit | Source |
|---|---|---|---|---|
| `ValidateBeforePublication` | Bytes durable, required validation succeeded, version published | After publication | `Released` | [ARCH] (MKT §7 L255) |
| `StoreThenQuarantine` | Bytes durable in a committed version with explicit pending/denied state | Only after an authorized satisfactory verdict and release transition | `Pending` or `Denied` | [ARCH] (MKT §7 L256; MVP §9 L597) |
| `ObserveAsync` | Normal durable publication | Immediately under ordinary ACLs | `Released` | [ARCH] (MKT §7 L257) |

| Rule | Tag |
|---|---|
| S3 success is returned only after `Committed` and only under the declared durable publication/processing profile | [ARCH] (MVP §9 L597) |
| Plugin success, a cache acknowledgment or local handoff completion is never a durability acknowledgment | [ARCH] (MKT §6 L235; MVP §20 L1550; §12 L938) |
| After-commit jobs cannot veto an acknowledged PUT | [ARCH] (MVP §9 L597) |
| Missing required audit or validation evidence prevents success | [ARCH] (MVP §12 L854) |
| On an ambiguous timeout the outcome is recovered by `CommitId` and version state, not by assuming an HTTP retry means failure | [ARCH] (MVP §9 L597) |
| Quarantine is a core-enforced access state; only a validated receipt plus an authorized policy transition changes it; disabling a scanner never marks pending versions clean | [ARCH] (MKT §7 L259, L261) |
| An optional synchronous remote-commit backup profile (SEAM-24) adds a pre-ack gate; IO reserves the position `pre_ack` for it and for `FreshnessProvider` | [ARCH] (MVP §14 L1009); position [PROPOSED] |
| A profile promising recovery of every acknowledged protection change persists that change synchronously to an independent namespace-private protection ledger before acknowledging (at `pre_ack`); otherwise the protection-state RPO is disclosed and uncertain recovery stays fail-closed | [ARCH] (MVP §14 L1013) |
| Future confidential freshness: a strict profile never acknowledges beyond the witnessed frontier (group commits included); bounded rollback detection stops acknowledging new writes once the maximum checkpoint age is exceeded; protection against total provider destruction needs an independently durable data copy. None of this enters the baseline data path | [ARCH] (CONF §8 L332-L337; §14 L539) |
| Quarantined (pending or denied) committed versions follow a declared HEAD/LIST disclosure rule (OD-IO-20); they are never silently omitted from ordinary listing and still respect holds, retention, quotas and backup policy | [ARCH] (MKT §7 L261) |
| Asynchronous processors whose binding declares an input policy such as `released-versions-only` see only released versions; ordinary after-commit consumers never read quarantined content without a separate inspection grant | [ARCH] (MKT §9 L376; §10 L501) |
| Asynchronous observers never enter PUT durability, and pipeline availability is never part of ordinary PUT durability | [ARCH] (FUTURE-FEATURES FF-004 L78; AI-DATA-FACTORY-FEATURE-GAPS §3.4 L91) |

### 3.16 Internal generations, head resolution and visibility

| Rule | Tag |
|---|---|
| Every publication, including overwrites in unversioned or versioning-suspended buckets, delete markers and metadata replacement, gets a fresh immutable internal generation and manifest identity | [ARCH] (MVP §6 L494) |
| (0.5) A PUT's generation is minted by the nv-stx-lb kernel when it authorizes the PUT (CSPRNG, ≥ 128 bits, one per minted PUT token, never from the client; SEAM-14 §3.15, INV-AUZ-64), bound by the PUT token and carried in SEAM-08 `PutTarget.generation`; the storage kernel adopts it at W1 and never mints one for a PUT (INV-IO-54). Every other publication's generation is minted by the storage kernel at candidate creation | [PROPOSED] (0.5; XO ruling X7 (a), 4 November 2026); freshness [ARCH] (MVP §6 L494) |
| Public `versionId` (may be `null`) is an alias resolved with the exact key; it is never a cache or read-pin identity | [ARCH] (MVP §6 L494) |
| Pinned reads, placement hints and capabilities bind to `(tenant, namespace, bucket, exact key, internal generation)` | [ARCH] (MVP §6 L494) |
| Subsequent head resolution sees the new generation; an in-flight read never switches to it | [ARCH] (MVP §6 L494) |
| A superseded generation is retained while valid reads or recovery need it, without being exposed as a historical S3 version where the API forbids it | [ARCH] (MVP §6 L494) |
| Version order at a key is commit order (`VersionSeq`), never generation numeric order | [PROPOSED] (INV-IO-45) |
| Restore promotion (`PublishRestore`) is not a new object publication: it re-establishes the checkpoint's committed versions with their recorded `InternalGenerationId` and `PublicVersionId` and verbatim records, so a generation is never assigned to different content; a different live version under the same identity halts promotion (SEAM-24 §3.15.1 step 2). Import publishes new generations | [ARCH] restore retains ownership and retention state (MVP §6 L466); [PROPOSED] reading of MVP §6 L494 for restore (SEAM-24 §3.14.3, OD-BAK-10) |
| Unversioned and null-version overwrites racing cached routing and range reads keep exact keys and generations distinct | [ARCH] (MVP §18 L1307) |

### 3.17 Multipart upload protocol

```mermaid
stateDiagram-v2
    [*] --> Initiated: CreateMultipartUpload (profile + pipeline pinned)
    Initiated --> Initiated: UploadPart / UploadPartCopy (part n, generation g staged)
    Initiated --> Completing: CompleteMultipartUpload (CommitId allocated)
    Completing --> Completed: commit (manifest references part manifests)
    Completing --> Initiated: validation deny / precondition fail (upload stays open)
    Completing --> Completing: ambiguous, reconcile by CommitId
    Initiated --> Aborted: AbortMultipartUpload / lifecycle expiry via canonical abort
    Completed --> [*]
    Aborted --> [*]: CP-017 reclaims unreferenced part records
```

| Operation | Behaviour | Tag |
|---|---|---|
| Create | Allocate `UploadId`; pin processing profile and pipeline generation; the upload record pins `FenceSet.writer` (`WriterFenceRef`), and Complete requires it to equal the current lock record (SEAM-06 §3.9); write the upload record; `multipart.initiated` | [ARCH] (MKT §6 L237; MVP §9 L592); fence rule [PROPOSED] (SEAM-06 §3.9) |
| UploadPart | Full W1..W6 for a part: admission, ingest, transform, protect, permit match, commit of the part record `(upload, part_number) → staged part manifest, checksum, part_generation`; each part independently retryable; any LB receives it, and it runs on the storage server holding the upload (per-upload server affinity, q182) | [ARCH] (MVP §6 L478; §9 L599; §12 L830, L916 as amended by q182; §18 L1309) |
| Part replacement | A new UploadPart for the same number commits part generation g+1; the g record becomes unreferenced staging | [ARCH] (MVP §9 L599; MKT §6 L198) |
| Part routing | Per-upload server affinity: Create and every later step (UploadPart, Complete, Abort, UploadPartCopy's part write) run on the storage server holding the upload; parts are not routed one by one. As built, in a pool of several targets that is target 0's node until an upload can name its own node (E4b-2) | [ARCH] (MVP §12 L916, amended by operator ruling q182, 22 November 2026) |
| UploadPartCopy | §3.18 with a part target; the source is read on the source's holder (source locality), and the part is written on the storage server holding the upload | [ARCH] (MVP §12 L916, amended by q182) |
| Complete | C1 verify upload exists, not aborted/completed, same namespace; C2 recheck current security requirements and revocations (not only the initiation pin); C3 resolve the client-selected ordered part list against committed part generations; C4 check part count and size limits; C5 build `ManifestKind::MultipartAssembly` referencing part manifests; C6 run `object.validate` on the actual ordered candidate; C7 publish under G1..G13 plus "upload state = Initiated"; C8 mark upload `Completed` with the resulting generation in the same transaction | [ARCH] (MVP §9 L599; §12 L916; MKT §6 L237) |
| Abort | Mark upload `Aborted`; parts become unreferenced; reclaim only unreferenced staging; `upload.aborted` advisory | [ARCH] (MVP §9 L599; MKT §6 L211) |
| Retry of Complete after success | Reconcile by upload record → `Completed{generation}`; the S3 adapter answers per SEAM-07 | [PROPOSED] |

Limits [ARCH] (MVP §8 L578): part numbers 1..=10,000; part size 5 MiB..=5 GiB except the final part;
assembled object ≤ 50,000 GiB = 53,687,091,200,000 bytes. All sums and offsets use checked u64
[ARCH] (MVP §8 L582). Accelerated parts above one RDMA registration use proven segmentation or HTTPS;
parts are never capped to fit a registration [ARCH] (MVP §8 L582). Cryptographic record and SDK call
limits never become whole-object caps [ARCH] (CONF §12 L436). Part checks never establish whole-object
validity [ARCH] (MVP §9 L599).

### 3.18 COPY, UploadPartCopy and metadata replacement

1. Resolve source and destination buckets inside the selected namespace; a cross-namespace source
   identifier is rejected without disclosure [ARCH] (MVP §6 L450; §7 L528).
2. Resolve the exact source generation and take a read pin on it [ARCH] (MVP §6 L494).
3. Authorize source read and destination write separately [ARCH] (MVP §7 L528).
4. Source release state must permit content reads; quarantined sources are blocked [ARCH] (MKT §7 L259).
5. Run `mutation.admit`, then the destination's `put.admit` and other PUT gates [ARCH] (MKT §6 L210).
6. Choose mode:
   - **Reference reuse (metadata-only COPY)** only when every row of the §3.10 reuse table matches and
     key policy allows; reuse pins are taken on every referenced record and checked at G9 [ARCH]
     (MVP §7 L528; §9 L595).
   - **Re-encode** otherwise: decode only the transforms recorded on the source records and apply only
     those selected for the destination; independent destination records; no envelope or dedup
     reference crosses an encryption-profile boundary; the destination may store unencrypted bytes;
     plaintext-to-encrypted, encrypted-to-plaintext and encrypted-to-encrypted copies are explicit
     configurations, and a `none` side makes no payload KMS call [ARCH] (MVP §9 L590; MKT §9 L483).
7. Publish with the full guard set; destination retention defaults apply; source retention, ACL,
   version, multipart and backup history are not transferred; an operator-directed cross-profile copy
   neither deletes retained originals nor promises to copy all history [ARCH] (MVP §10 L657; §18 L1337;
   MKT §9 L485) and [PROPOSED].
8. Descriptor inheritance for the destination follows the documented rule in OD-IO-12 [ARCH]
   (MVP §13 L985 requires a documented behaviour).

Metadata replacement (S3 copy-to-replace) is a COPY to the same key with a fresh generation; its records
are reused by reference when the reuse table matches [ARCH] (MVP §7 L526) and [PROPOSED]. A COPY may
prefer source locality but only within the namespace [ARCH] (MVP §12 L916, L967).

### 3.19 DELETE, delete markers and DeleteObjects

[ARCH] The object head carries deletion state (MVP §6 L473); a retained version stays protected when a new
version or delete marker is created (MVP §7 L548); every deletion checks current protection through the
same concurrency protocol as retention updates (MVP §7 L550). The internal effects below are [PROPOSED];
public versionId and response semantics are SEAM-07.

| Request | Bucket versioning | IO effect (single commit) |
|---|---|---|
| DELETE key | Unversioned | New generation recorded as a tombstone; head deletion state = deleted; previous generation superseded and unreferenced after pins drain |
| DELETE key | Enabled | New generation of kind `DeleteMarker`; head deletion state = marker; prior versions unchanged |
| DELETE key | Suspended | `DeleteMarker` with the `null` public version; a previous `null` version is superseded |
| DELETE key + versionId | Any | Permanent version deletion: G11 retention/legal-hold/governance check via SEAM-06; version record removed from visibility; if it was head, head moves to the latest remaining version by `VersionSeq` |

Guards for deletion: G1, G2, G3 (conditional delete where SEAM-07 supports it), G4 (writer lock), G5,
G10 (usage release), G11, G13 [PROPOSED]. `mutation.admit` runs before execution [ARCH] (MKT §6 L210).
Physical reclamation happens later through CP-017 under kernel guards, never inside the delete commit
[ARCH] (MVP §10 L746).

DeleteObjects: up to 1,000 keys, not atomic across keys, batched internally with a per-object result,
per-object retention and authorization checks, bounded work queues and idempotent retries
[ARCH] (MVP §7 L522). [PROPOSED] Each key is an independent `DeleteObject` commit, executed with bounded
parallelism (default 16); a failing key does not affect others (OD-IO-10). It needs no bucket job binding
[ARCH] (CPD §2 L79).

### 3.20 Other publication routes

| Route | Behaviour | Tag |
|---|---|---|
| Derived output (CP-008 and later) | `host.finish_output(output_handle, checksum, lineage)` stages a proposal; IO publishes it through W5-W7 with lineage, source-dependent policy and destination authorization; output bytes, length, checksum and ETag describe the new object; staged through `OutputWriter`/`MutationProposal`, with the kernel rechecking current source/destination authority, locks and retention before effects; `process(job_context, source_reader, output_writer, private_state) -> ProposedResult` is the conceptual SDK entry (SEAM-16) | [ARCH] (MVP §20 L1494; MKT §9 L399, L405, L412; CPD §2 L72; §3 L139-L141) |
| Restore and import | Restore: CP-005 stages into the fenced namespace staging domain and the kernel promotes it through `PublishRestore` batches (§3.4; SEAM-24 §3.15.1 step 2) with the applicable guards and preserved version identities (§3.16); import: `PublishImport` with new generations and the same final gates as PUT (SEAM-24 §3.16 I5-I6). Both publish through the same applicable guards, recovering identity/configuration and required keys and publishing one coherent checkpoint after checksum/ACL verification; never rewind neighbours, reduce retention or restart a retention timer; restore under a conservative protective hold while the latest protection state is uncertain; issue a new access/fencing generation and advance the namespace fencing epoch before re-enabling writes; unresolved workflow locks stay blocked | [ARCH] (MVP §6 L434, L466; §7 L556; §14 L1011, L1013; MKT §6 L237) |
| Kernel side of backup/restore (CP-005) | The kernel validates the selected checkpoint/protection context, maintains source pins and enforces protection-state rules, recovery epochs and restore authorization before publication or reclamation; CP-005 builds snapshot/replay ordering and recovery barriers on the kernel's backup barriers | [ARCH] (CPD §3 L123; §5 L218) |
| Trust-class import (baseline to confidential) | Not a native cross-namespace COPY: a new namespace identity and fresh cryptographic authority; read raw source records directly when no source transforms exist, otherwise decode with the source's providers and authority; the destination encrypts; source retention and holds continue; no automatic deletion | [ARCH] (CONF §15.3 L633-L635) |
| Checkpoint and dataset publication (future AI packages) | Completion marker, job/attempt identity, bounded idempotent retries and conditional publication through `PublicationSink`; readers never select an incomplete generation; a cache fill is never durable publication | [ARCH] (FUTURE-AI-DATA-CENTER-PLAN §4 L60; FUTURE-FEATURES FF-005 L84) |
| CP-003 bulk jobs | Invoke canonical per-object operations with conditional generation and idempotency | [ARCH] (CPD §3 L109-L111) |
| Version metadata mutation (tags, rich metadata) | No new generation; kernel mutation path with G1, G2, G4, G5, `mutation.admit`; a tag mutation emits `object.tags-changed`, a rich or system metadata mutation emits `object.metadata-changed` (SEAM-03 §3.6.6) | [PROPOSED] (anchored on MVP §7 L568 "applying a relevant metadata change") |
| Browser POST, replication promotion | Same final gates as PUT when supported | [ARCH] (MKT §6 L237) |

### 3.21 Read protocol (GET, range GET, HEAD)

| Step | Actor | Action | Source |
|---|---|---|---|
| R1 Admit and resolve | nv-stx-lb (CP-021/CP-018), metadata path | Authenticate, authorize; resolve one consistent `(head → generation)` or `(versionId → generation)` with version record and release state (the version release row, SEAM-03 §3.6.7) from the same snapshot; evaluate conditional GET against that version; for generated objects enforce the core-recorded source-dependency policy | [ARCH] (MVP §9 L605; MKT §6 L241-L242) |
| R2 Gates | kernel, hooks | Finish enabled `get.admit` and `get.prepare` before issuing any usable transfer authority; quarantine blocks ordinary GET, ranges, COPY source and accelerated reads; call `FreshnessProvider::authorize_read(FreshnessReadContext)` with the generations resolved at R1 (SEAM-06 §3.16; SEAM-03 §3.8); a hook error denies the read | [ARCH] (MVP §9 L605; MKT §7 L259; MVP §4 L341; §18 L1325); position [PROPOSED] |
| R3 Pin and capability | kernel | Only after `authorize_read` returned a `ReadPermit`: take a read pin on the generation; issue a SEAM-14 `CapKind::ObjectRead` capability (§3.22) for the selected worker. If the namespace audit policy requires read audit, admit the A2 begin record (`s3.access.allowed`) through `AuditAdmission::admit(.., AuditClass::BeginDurable)` (SEAM-18 path S1) after R3 and before the first byte of R7; no byte is emitted until its `AuditRef` returns; at the SEAM-18 `recovery-floor` tier such a read is refused (`TEL_AUDIT_RESERVE_FULL`, SEAM-18 §3.9) | [ARCH] (MVP §9 L613; §12 L964); access audited according to policy (MVP §16 L1091); ordering and A2 class [PROPOSED] (SEAM-18 §3.7, OD-TEL-05) |
| R4 Schedule | nv-stx-lb with CP-013 | Choose the execution worker (SEAM-11); reuse the manifest lookup already needed; source choice may vary per window, the worker stays fixed for the request | [ARCH] (MVP §12 L884, L902) |
| R5 Plan and fetch | execution worker | Map the range to covering extents page by page; batch chunk-location resolution per bounded window; fetch only required records; healthy EC reads only needed data fragments; degraded reads choose a valid sufficient set | [ARCH] (MVP §9 L609; §12 L884, L902; §18 L1232) |
| R6 Verify and decode | execution worker, CP-012/010/011 | Recheck fragment identity, generation and checksum; reconstruct if needed; verify AEAD when encrypted; decode only the encodings recorded on each record; `get.inspect` on authorized windows | [ARCH] (MVP §9 L605; §12 L886; MKT §6 L244) |
| R7 Emit and complete | worker → nv-stx-lb relay windows or direct cuObject | Stream (first byte only after the A2 `AuditRef` when read audit is required, R3); never splice another version after bytes start; release pin; when an A2 begin record exists, call `AuditAdmission::complete` with bytes and outcome (a lost completion is reconciled as `interrupted`, SEAM-18 §3.7); `get.completed` reports observed outcome only | [ARCH] (MVP §9 L607, L611; §12 L971); A2 completion [PROPOSED] (SEAM-18 §3.7, OD-TEL-05) |

Each row is `IoStep::R1`..`IoStep::R7` (§3.8) in traces and spans.

**Whole-object digest on GET (B2).** The whole-object `payload_sha256` check on GET is OFF by default. A namespace turns it ON by being listed in storage's PILOT key `namespace_profiles.get_whole_digest_on`. The retired key `get_whole_digest_off` is refused as unknown, never ignored. With the check OFF, the per-record CRC-32C still verifies every byte before it is sent (INV-IO-12), and the session reports `DigestSkipped`, never verified. A confidential namespace always verifies the digest, whatever the caller asks (`whole_digest_for`, tag `G-digest`; fail-closed only, since PUT refuses the confidential trust class). Object Lock COMPLIANCE and an end-to-end-digest profile have no representation yet; the change that adds either routes it through `whole_digest_for`. At startup storage logs the effective mode (default off, and each namespace that is on), so a run that claims whole-object integrity can show the check was ON. Trade-off accepted by the SEAM-05 owner: record CRCs cannot catch a writer bug or misordered records, which the whole digest would. [PROPOSED] (XO operator directive "faster than MinIO", 7 November 2026; SEAM-05 owner's ruling (b), a per-namespace switch, with (c) after the DEV-3 scrub; code #1113)

**Hashing pool (S6.10).** A GET that hashes (an opted-in or confidential namespace) sends its records to a fixed per-process pool of `(CPUs/2).clamp(2, 32)` threads (`get-sha256-N`) through one bounded queue of 4096 entries, with at most one record of that GET in flight. A full queue fails that GET closed (never an unverified success). No GET starts its own thread. [PROPOSED] (code #1113; basis: b1 run-20261107T042912Z, 7,606 `clone3` over 7,102 GETs before the pool)

```rust
pub struct ReadPlan {
    pub generation: InternalGenerationId,
    pub manifest_root: ManifestId,
    pub range: Option<ByteRange>,                 // SEAM-02 ByteRange; SEAM-07 converts S3 inclusive ranges
    pub representation: RepresentationRequest,    // Ordinary | Derived { representation_id }
    pub window_bytes: u32,                        // planning window, SEAM-09 tunable
}
// `ByteRange` is `nv_stx_types::ByteRange { start, end_exclusive }` (SEAM-02, half-open, checked u64).
```

| Rule | Tag |
|---|---|
| Ordinary GET returns the accepted logical bytes unchanged; byte-changing processing is a materialized object or an explicitly addressed representation with its own length, checksum, ETag, HEAD and range semantics | [ARCH] (MVP §9 L607; MKT §1 L46) |
| Explicit `none` needs no transform provider or payload key call; GET follows manifests without CP-009 | [ARCH] (MVP §9 L605) |
| A required decoder/provider missing for an existing record causes an explicit error, never reinterpretation as raw data | [ARCH] (MVP §9 L605) |
| A checksum is not proof of authenticity; AEAD is checked when the record is encrypted; checksums are checked in every representation | [ARCH] (MKT §6 L244) |
| No bytes of an unauthenticated decrypted buffer reach a client | [ARCH] (MVP §9 L609) |
| Small ranges never cause a whole-object read. Inside a record, a sub-record read of a raw record reads and verifies only the covering SEAM-04 check blocks (§3.8 block checksum table; CT-PF-18/19); a compressed or encrypted record is fetched and verified whole before slicing, because unverified bytes are never released (OD-IO-21, closed) | [ARCH] (MVP §18 L1232; §9 L605); record rule [PROPOSED] |
| A stale location is distinguished from a missing object: refresh and try a bounded alternate source (default 2, [PROPOSED]) for the same pinned generation; a routing miss never proves `NoSuchKey` | [ARCH] (MVP §12 L882, L969) |
| After response bytes start: recover verified missing chunks of the same version or terminate the response | [ARCH] (MVP §12 L971) |
| An offloaded nonowner receives encoded records/fragments and decodes; owners never decompress first and ship expanded bytes | [ARCH] (MVP §12 L900, L948) |
| A top-of-rack deployment does not imply that an object's chunks are local or that a nonowner worker avoids source reads; no read preference relaxes §3.11 placement guarantees | [ARCH] (MVP §12 L844, L902) |
| HEAD performs R1 and returns metadata of the resolved version; no data capability is issued | [PROPOSED] (consistent with MVP §12 L965) |
| Long-running reads revalidate capability policy at bounded intervals and fence revoked transfers without reusing live buffers (interval OD-IO-06) | [ARCH] (MKT §6 L245; MVP §13 L989) |

```mermaid
sequenceDiagram
    autonumber
    participant C as S3 client
    participant L as nv-stx-lb
    participant K as Kernel (metadata path)
    participant W as Execution worker (nv-stx-storage)
    participant S as Source holders (CP-014)
    C->>L: GET key [Range]
    L->>K: authz and resolve head to generation, version, release state (one snapshot)
    K-->>L: generation, manifest root, release=Released
    L->>K: get.admit / get.prepare
    K->>K: FreshnessProvider::authorize_read (baseline: no I/O)
    K->>K: R3 read pin + CapKind::ObjectRead; A2 begin audit if read audit required (AuditRef)
    K-->>L: ObjectRead capability(gen, range, worker)
    L->>W: dispatch with capability (SEAM-08)
    loop per bounded window
        W->>K: manifest page(s) for window
        W->>S: fetch encoded records / data fragments
        S-->>W: records
        W->>W: verify checksum (+AEAD), reconstruct, decode recorded tags
        W->>L: verified logical bytes (relay window or direct cuObject)
        L->>C: HTTPS bytes
    end
    W->>K: release read pin, A2 completion if begun, get.completed (async)
```

### 3.22 Capabilities

[ARCH] Internal requests carry short-lived capabilities scoped to tenant, namespace, bucket, exact object
key, immutable internal generation, byte range, operation, worker identity, writer fencing counter where
relevant, binding/provider profile and policy generation; public aliases are resolved before issuance;
only the namespace worker and device context may use them (MVP §9 L613).

[PROPOSED] The capability is SEAM-14's `ScopedCapability` (SEAM-14 §3.15): SEAM-14 owns the header
(`capability_id`, kind, issuer, holder binding with worker, instance and execution generation and device
context, `issued_at_ms`, `ttl_ms`), the scope binding (tenant, namespace, bucket, exact key, generation, range,
operation, writer fence, binding/provider profile, policy generation), the verification order, lifetime,
attenuation, revocation and the MAC tag. IO declares no capability struct, kind or time base of its own; it
chooses the kind per step and supplies only the operation-specific payload carried in `CapBody.io`:

| IO step | SEAM-14 `CapKind` | IO payload (`IoCapabilityFields`) |
|---|---|---|
| R3 read (range, reconstruct, decode) | `ObjectRead` (1) | none |
| W2 stage PUT / part bytes | `ObjectStage` (2) | `commit_id` |
| W6 publication on an execution worker | `ObjectPublish` (3) | `commit_id` |
| DELETE (§3.19) | `ObjectDelete` (5) | `commit_id` |
| W4 replica or EC fragment write to a peer (§3.27); no S3 key (MVP §4 L335) | `ReplicaWrite` (6) | `commit_id`, `record_ids`, `allocation`, `placement_generation` |
| R5 encoded-record fetch for offload | `PeerFetch` (7) | `record_ids` |
| MT3-MT7 maintenance (§3.26) | `Maintenance` (11) | `record_ids`, `placement_generation` |

```rust
/// SEAM-05 payload of SEAM-14 `CapBody.io` (DM-CBE, within its 1,024-byte bound). Everything else in the
/// capability is SEAM-14's. Unknown version ⇒ reject.
pub struct IoCapabilityFields {
    pub schema_version: u16,                          // 1
    pub commit_id: Option<CommitId>,
    pub record_ids: SmallVec<[RecordId; 8]>,          // records the holder may write or fetch
    pub allocation: Option<AllocationId>,             // SEAM-02 kind 0x000A; target allocation (SEAM-03 `0x27`)
    pub placement_generation: Option<PlacementGeneration>, // SEAM-11; validated proposal generation
}
```

| Rule | Tag |
|---|---|
| Lifetime is SEAM-14 `ttl_ms` (default 30 s, maximum 300 s, renewable by flag) checked holder-relative per SEAM-14 §3.15 step 4; IO never compares wall-clock expiry between nodes | [PROPOSED] (SEAM-14 §3.15, OD-AUZ-05) |
| Long-running reads and streams revalidate at least every 5 s and at every manifest-page boundary and credit grant (OD-IO-06, owned by SEAM-14 OD-AUZ-07; SEAM-09 OD-TR-14) | [ARCH] bounded revalidation (MVP §13 L989); interval [PROPOSED] |
| A replica write carries `fence.namespace_epoch` and, when a lock applies, `fence.writer` through the SEAM-14 binding (SEAM-06 `FenceSet` members) | [ARCH] (MVP §9 L613); member form [PROPOSED] (SEAM-06 §3.4) |

Possessing a chunk location or RDMA token does not authorize disclosure; direct data-serving workers
enforce plugin gates themselves; stale operations are revoked or fenced and completions drained before
buffer reuse [ARCH] (MVP §9 L613; MKT §6 L247).

### 3.23 Pins, leases and reachability

[ARCH] Within each namespace, every committed version, multipart upload, active read, staging lease,
retained snapshot and incomplete backup checkpoint is protected, using immutable-root reachability with
durable pins, generation fences and a conservative reclamation delay (MVP §10 L748).

| Pin kind | Holder | Scope | Lifetime | Persisted | Released by | Tag |
|---|---|---|---|---|---|---|
| Staging lease | IO executor | candidate (`CommitId`) records | 300 s, renewed every 30 s while progressing | SEAM-03 `StagingLease` record; SEAM-04 record headers carry its `staging_lease_id` | commit (E9) or abandonment | [PROPOSED] values; concept [ARCH] (MVP §6 L496) |
| Upload pin | upload record | committed part records of an open upload | until Complete or Abort | upload record | Complete (becomes version reference) / Abort | [ARCH] (MVP §10 L748) |
| Read pin | read executor | one generation | 60 s lease, renewable; node-local up to 15 min, durable registration beyond | node-local, then MD | end of response | [PROPOSED] (OD-IO-13) |
| Reuse pin | IO executor (dedup, metadata-only COPY) | one record coordination entry | until commit converts it to a reference, or abort | SEAM-03 RecordDirectory `0x22` entry (the coordination record) and RecordPin `0x23` | E9 or abort | [ARCH] (MVP §9 L595; §10 L750) |
| Backup pin | kernel (`kernel::protection`) per `Active` or `Paused` backup policy; CP-005 never holds or releases it | records retired after the namespace reclaim floor; MVCC versions at `barrier_ts` (snapshot lease); outbox events after the last accepted vector (mandatory consumer `bak:<policy_id>`) | until the checkpoint is accepted (the floor advances) or the policy is deleted | SEAM-24 §3.12 (reclaim floor, snapshot lease, consumer frontier; no RecordPin rows) | checkpoint acceptance | [ARCH] (MVP §14 L997, L1007); mechanism [PROPOSED] (SEAM-24 §3.12) |
| Maintenance pin | maintenance executor | old locations during replacement | until readers/recovery moved past | job record | §3.26 step MT6 | [ARCH] (MVP §17 L1205) |
| Retention / legal hold | LK | version and all referenced chunks | per SEAM-06 | version record | SEAM-06 | [ARCH] (MVP §7 L550) |

Reclamation delay: [PROPOSED] default 1 hour and never less than the maximum node-local read-pin lifetime
plus the clock-uncertainty bound from SEAM-06. Reference counts may accelerate reclamation but never
prove that a shared chunk is unreachable [ARCH] (MVP §10 L748). Leases are fenced by lease generation
(compare-and-swap), not by wall-clock comparison on a single node [PROPOSED] (SEAM-06 owns time).

### 3.24 Reuse-pin versus GC handshake (when CP-009 or metadata-only COPY reuses records)

[ARCH] A writer acquires a reuse pin conditionally against the chunk's live generation; GC changes the
same coordination record to retiring before deletion, preventing new pins; reclamation waits for existing
pins, read epochs and retention barriers; a writer that loses the race creates a fresh protected record
(MVP §10 L750). GC works against a defined metadata snapshot plus the active lease/pin set and never
reclaims chunks published after that snapshot (MVP §10 L750).

```mermaid
sequenceDiagram
    participant W as Writer (IO, W3)
    participant D as RecordDirectory 0x22 entry (MD coordination record)
    participant G as GC apply (kernel, CP-017 proposal)
    W->>D: CAS acquire reuse pin if state=Live and gen=g
    alt pin acquired
        D-->>W: pinned (gen g)
        W->>W: reference record in manifest, G9 rechecks at commit
    else state=Retiring or gen changed
        D-->>W: lost
        W->>W: encode fresh record through selected pipeline
    end
    G->>D: CAS state Live to Retiring if gen=g and no new pins
    G->>G: wait for existing pins, read epochs, retention, backup reclaim floor (SEAM-24 §3.12)
    G->>D: reclaim (scoped destructive op to CP-014)
```

### 3.25 Crash recovery, abandoned stages and ambiguity reconciliation

| Crash point | Durable evidence | Recovery action | Client-visible result | Tag |
|---|---|---|---|---|
| Before `Reserved` | none | none | request failed | [ARCH] (MVP §9 L601) |
| `Reserved`, no data | reservation + `StagingLease` record | lease expiry → CAS `Abandoned`; release reservation (idempotent) | request failed or connection lost | [ARCH] (MVP §9 L601; ADMIN §6 L214) |
| `DataDurable` | SEAM-04 records carrying `staging_lease_id` plus the SEAM-03 `StagingLease` record; receipts | lease expiry → kernel writes the abandonment marker at the exclusion key by CAS (fails if the version committed); CP-017 then proposes reclaim of the records whose `staging_lease_id` names the abandoned lease | failed | [ARCH] (MVP §9 L601; §10 L746); marker [PROPOSED] |
| `ManifestStaged` | `StagingLease` record with the staged or inline manifest | executor alive: continue; else lease expiry → abandonment CAS as above | failed | [ARCH] (MVP §9 L601) |
| Commit sent, outcome unknown | maybe version with `CommitId` | reconcile (below) | success only if reconciled `Committed` | [ARCH] (MVP §9 L597; §12 L954) |
| Committed, before response | version | none; LB or client retry resolves; a client PUT retry is a new generation; Complete retry reconciles via upload record | error to client, data committed | [ARCH] (PDE §6 L131; MVP §12 L854) |
| Committed and acknowledged, then power loss | version + receipts past flush | none: must survive within the declared fault model | none | [ARCH] (MVP §18 L1266) |
| Partial protection (some members missing) | some receipts | never committed; abandoned | failed | [ARCH] (MVP §11 L770) |
| Torn record tail | checksummed recovery records | SEAM-04 recovery | none | [ARCH] (MVP §5 L377) |

Ambiguity reconciliation [PROPOSED] (implements MVP §9 L597, §12 L954, L971):

1. The party that lost the outcome (nv-stx-lb or the executor) calls `reconcile(commit_id)` on any
   storage node of the namespace.
2. Read the candidate's exclusion key, the version record `(bucket, key, generation)` and any staged
   candidate in one snapshot.
3. Marker outcome `Committed` (equivalently, a version with this `CommitId`) → `Committed`; return the stored outcome.
4. Marker outcome `Abandoned` or an abandoned candidate → `Abandoned`.
5. Candidate staged and its lease live → `InProgress`; wait up to the reconcile deadline (default 30 s)
   and repeat.
6. Candidate staged and its lease expired → write the abandonment marker at the exclusion key by CAS.
   The commit transaction writes the same key (G13), so exactly one of commit and abandonment succeeds
   (INV-IO-44). Report the winner.
7. Never answer success unless step 3 holds; never re-execute the mutation under the same `CommitId`.

The recovery reconciler runs at storage start and every 60 s [PROPOSED], scanning expired `StagingLease`
records (bounded per namespace) and, at start, the SEAM-04 §3.19 `RecoveryReport` (records found with their
`staging_lease_id`): a present record whose lease is expired or abandoned and that no version references is an
orphan proposed to CP-017. Abandoned staging recovery stays
active when no lifecycle binding exists [ARCH] (MVP §10 L746; CPD §3 L117). Core cleanup never depends
on a plugin callback [ARCH] (MKT §6 L211).

One-sync crash replay [PROPOSED] (S6.20 E3a + S4.6 tags, #1661, lane nv-stx3):

- One-sync crash replay publishes with the carried `request_id` and `audit_event_id` (`OBJECT_META` v2, SEAM-04):
  the same T1 event, never a fresh one. A v1 carrier is reminted, logs one WARN and never refuses start.
- A tagged PUT is one-sync eligible: its tag set is durable in the carrier before the 200, and the replay publishes it
  (ObjectTags via `version_rows`). A carried tag set that `tag_set_rule` refuses is `IO_INTEGRITY_FAILURE`
  (INV-IO-22), quarantined after 3 attempts, never published without its tags.
- A compressed bucket's whole PutObject is answered one-sync (S6.21 T1, SEAM-05 owner ruling of 22 November 2026;
  #3898, commit b8c47805d6). Its held single or last record goes through the session codec (LZ4, or `none` when it
  does not shrink, INV-IO-11) with OBJECT_META in the header, as a raw carrier's, never keyed, under one fdatasync.
  Encryption, dedup, erasure coding, chained holds and every UploadPart stay as before: two-sync, or raw only
  (`services/nv-stx-storage/src/exec/put.rs` `one_sync_transforms` L558-577; `crates/nv-stx-object-io/src/pipeline/
  put.rs` `holds_as_carrier` L1200-1208, false for a sealed session).
- An UploadPart of 2..=16 records is answered one-sync, as a PutObject of 2..=16 records is, only behind the storage
  key `object_meta_one_sync_multipart_parts` (S6.21 gap 3d'; SEAM-05 owner ruling and XO final ruling of 23-24
  November 2026; #4099, commit 0ed36b4671). The key is a `data-path` product key, OFF when absent (q133, q172), and
  AND-ed with `object_meta_one_sync` and `object_meta_one_sync_multi_record` (`services/nv-stx-storage/src/config.rs`
  L267-273, L1170-1171; `exec/bench_ack.rs` `multipart_parts` L914-918). The held last record carries OBJECT_META v5
  with the part section, written after the earlier records are durable; no format change, and `object_meta_fits`
  counts the section (`exec/put.rs` L3374-3383: an unconditional, unpinned part only). The replay re-stages the part
  only, never a version; it is refused over an aborted or completed upload and never overwrites a newer copy of the
  part number (next bullet), and a Complete over an answered, unpublished part is held by the read barrier
  (`S3_PART_INVALID` before it, nothing written). Unchanged: with the key off a multi-record part is two-sync through
  `commit_part`; conditional, compressed, encrypted and dedup parts stay two-sync; and with the key on, a node bound
  into cross-server protection or an EC layout still acks two-sync (`exec/route_put.rs` L1414-1420). Owed (MED, the
  owner's and XO's): a DENY test of two coordinators interleaving one part number; today the cross-node barrier (q90
  Q3) is the guard.
- Replay condition 3 (q79; `services/nv-stx-storage/src/exec/bench_replay.rs` `entry_matches` L1107-1137): each
  earlier record a carrier lists is read back whole and must match its entry's record ID and locator, with the bytes
  read as long as the rebuilt receipt's stored length (since #3898; before it the logical length, which refused
  every compressed earlier record). A CRC entry (OBJECT_META v7/v8, CHUNK_LINK v2) also pins the receipt's logical
  length and its stored-payload CRC-32C, which must equal a fresh CRC-32C of the bytes read; for a compressed record
  the CRC is over the stored bytes. A SHA-256 entry (v5/v6, CHUNK_LINK v1) needs stored length == logical length, so
  raw records only, and the payload's SHA-256. Any mismatch is `IO_INTEGRITY_FAILURE` and the carrier is held.
- Owed (E3b), a forward note and not yet a rule: the one-sync ack `AuditRef` `required:true` with a carried position
  (INV-IO-48); lane nv-stx3 brings the rule text first.
- Key writer ordering against answered one-sync PUTs (SEAM-05 owner ruling (b), 10 November 2026; as built by #1697,
  `services/nv-stx-storage/src/exec/bench_ack.rs`) (INV-IO-45). With a PD TSO configured, commit times are raw TSO
  stamps everywhere, observed by the commit clock and never lifted; only the wall-clock bed path (no TSO) still lifts.
  A key's unfinished one-sync publications are ordered by their raw stamps. Every writer of an object key that takes a
  commit time (today the normal-path PUT and CompleteMultipartUpload; writer-lock transactions take the fence but no
  commit time) first calls `fence_key_writer`: the key takes no new early place, the writer waits for the key's
  already-answered publications to settle (bounded by the request deadline and the read barrier, else
  `MD_AUTHORITY_UNAVAILABLE`, nothing written), and only then takes its commit time through `KeyWriterFence::issue`. A
  time not strictly later than the key's highest answered stamp is refused (`ERR_INTERNAL`, one ERROR log, nothing
  written), never lifted; that path is reachable only through a bug. Scope is one storage node; other nodes' answered
  PUTs are ordered by the cross-node barrier.
- The ordered-part supersede compare (INV-IO-45; SEAM-05 owner rule (b), 24 November 2026; #4099, commit
  0ed36b4671). An ordered (replayed one-sync) part is compared with the stored row of its part number on one key, the
  stored row's order stamp: `part_generation.max(uploaded_ns) >= uploaded_ns` makes the replay `Superseded`
  (`crates/nv-stx-object-io/src/pipeline/multipart.rs` L880-889). A one-sync row's two values are equal; a two-sync
  row's `uploaded_ns` is its commit time, a TSO taken after the key writer's fence, and `KeyWriterFence::issue` refuses
  any time at or below the key's answered stamp (`exec/bench_ack.rs` L2905-2920), so a replay never wins over a row
  committed after its stamp. Before #4099 the compare took a two-sync row's arrival generation (1, or the stored one +
  1), and an answered, given-up one-sync part replayed at a later start overwrote a later two-sync re-upload of the
  same part (MP1 and C8b parts included). Residual edge (MED, fails safe): a two-sync row written with option (A) off
  carries a wall-clock `uploaded_ns`; with the host clock ahead of PD and (A) turned on across a restart, a later
  answered part could land `Superseded`, and the client's Complete then fails on its ETag (`InvalidPart`), never a
  silent wrong part.

### 3.26 Maintenance plan/apply protocol (CP-016, CP-017)

This seam owns the plan/apply/receipt protocol between `MaintenancePlanner` providers and kernel
validation. SEAM-03 stores the task and job records; SEAM-16 supplies `JobCoordinator` leases and the
provider trait signature; SEAM-11 supplies placement policy; this section defines what is proposed, what
the kernel checks and the order of effects. [ARCH] Planners return advisory plans from scoped inventory;
the kernel validates current topology, leases, protection, reachability and pins before applying (MVP
§20 L1497); CP-016 uses the same scoped placement/persistence interfaces as normal operation (MVP §17
L1199).

```rust
pub struct MaintenanceProposal {
    pub proposal_id: ProposalId,
    pub planner: ProviderRef,                    // CP-016 or CP-017 + version
    pub job: JobLeaseRef,                        // SEAM-16 JobCoordinator lease and fence
    pub tenant_id: TenantId, pub namespace_id: NamespaceId,
    pub kind: MaintenanceKind,
    pub targets: Vec<MaintenanceTarget>,         // exact generations only
    pub snapshot: MetadataSnapshotRef,           // snapshot the plan was computed from
    pub priority: MaintenancePriority,
    pub budget: MaintenanceBudget,               // bytes, IOPS, concurrency (SEAM-21 fairness)
}
pub enum MaintenanceKind {
    Scrub, Repair, Rebuild, Rebalance, Compact, ConvertReplicasToEc, ReclaimAbandoned, ReclaimUnreachable,
}
pub struct MaintenanceTarget {
    pub subject: MaintenanceSubject,             // Record | Stripe | Segment | StagedCandidate
    pub protection_generation: u64,
    pub placement_generation: PlacementGeneration,
    pub proposed_sources: Vec<LocationRef>,
    pub proposed_destinations: Vec<AllocationProposal>,  // CP-013 proposal, empty for reclaim/scrub
}
pub struct MaintenancePriority { pub missing_protection: u8, pub reference_count_bucket: u8, pub is_metadata: bool }
pub struct MaintenanceOutcome {
    pub proposal_id: ProposalId,
    pub applied: Vec<(MaintenanceSubject, u64 /* new protection generation */)>,
    pub retiring: Vec<LocationRef>,
    pub reclaimed_bytes: u64,
    pub rejected: Vec<(MaintenanceSubject, IoErrorCode)>,
}
```

```mermaid
stateDiagram-v2
    [*] --> Proposed
    Proposed --> Rejected: static validation fails (scope, generation, last-copy, reserve)
    Proposed --> Copying: validated, sources pinned
    Copying --> Verified: new copies durable + checksums/reconstruction verified
    Copying --> Cancelled: cancel before apply (new copies become unreferenced)
    Verified --> Applied: apply transaction commits new protection generation
    Verified --> Rejected: apply guards fail (generation moved, pins, retention)
    Applied --> Retiring: old locations marked retiring
    Retiring --> Reclaimed: readers, recovery and backup moved past, reclamation delay elapsed
    Rejected --> [*]
    Cancelled --> [*]
    Reclaimed --> [*]
```

Protocol (step labels MT1..MT8 are maintenance steps, not delivery stages):

| Step | Who | What | Tag |
|---|---|---|---|
| MT1 Plan | CP-016/CP-017 | Read scoped snapshot/inventory; propose exact targets; prioritize under-protected metadata, heavily shared dedup chunks, least protected and most referenced data | [ARCH] (MVP §11 L812; §17 L1204) |
| MT2 Validate | kernel | Namespace scope; generations exist; policy; capacity grant and repair reserve; no step can drop the last valid protection set; rack identity unchanged | [ARCH] (CPD §4 L156; MVP §18 L1304) |
| MT3 Copy | IO maintenance executor | Read sources with checksum verification; write destinations through CP-014/CP-012 with the same placement validation as §3.11; collect durability receipts | [ARCH] (MVP §17 L1199) |
| MT4 Verify | IO | Verify reconstructed data and persist the required protection before changing authoritative locations | [ARCH] (MVP §17 L1205) |
| MT5 Apply | kernel via CP-019 | One transaction: recheck reachability, retention/holds, pins, current placement generation; switch authoritative locations to a new protection generation; fence replaced identities; emit hint invalidations | [ARCH] (MVP §17 L1199; §12 L886) |
| MT6 Retire | kernel | Old locations retiring; removed only after readers and recovery state moved forward and backup checkpoints no longer need them | [ARCH] (MVP §17 L1205; §14 L1007) |
| MT7 Reclaim | kernel → CP-014 | Scoped destructive operation; reclaimed space reassigned only after the provider ensures stale bytes cannot be read | [ARCH] (MVP §10 L746; §5 L375) |
| MT8 Record | IO + SEAM-16 | Progress and outcome on the job record; tasks resumable | [ARCH] (MVP §17 L1204) |

| Rule | Tag |
|---|---|
| Replication-to-EC conversion validates new protection and atomically publishes the new layout before releasing replicas | [ARCH] (MVP §11 L772; ADMIN §9.3 L298) |
| Compaction writes new durable segments, changes locations transactionally, removes old segments only after readers, backups and recovery no longer need them | [ARCH] (MVP §10 L752) |
| A tag correction or physical move triggers re-evaluation, drains unsafe new allocations and schedules protected migration; under-protection is reported, never claimed full | [ARCH] (MVP §11 L808-L810) |
| API cancellation cannot drop the last valid copy or reclaim a live buffer early | [ARCH] (ADMIN §9.3 L299) |
| Scrub and repair operate on raw or transformed records without working DEKs or S3 names | [ARCH] (MVP §18 L1325; CONF §5.2 L200) |
| Repair re-establishes the same policy from eligible shared capacity without referencing another namespace's data or weakening protection | [ARCH] (MVP §18 L1304) |
| A node join never requires re-encoding the entire cluster | [ARCH] (MVP §11 L772) |
| Retention-aware relocation replaces redundant copies only after verified replacement protection is durable | [ARCH] (MVP §7 L550) |
| A replacement node returns to normal allocation only after a final scrub and confirmed protection, quorum and backup continuity | [ARCH] (MVP §17 L1206) |
| Planners propose from scoped snapshots; the kernel validates current ownership, failure-domain/durability requirements, pin/retention state and final action authority | [ARCH] (MKT §9 L426; MVP §20 L1474) |
| Plans respect tenant foreground workloads, repair reserves and target-device endurance | [ARCH] (MVP §17 L1204) |
| Replacement media are registered with new identities; reused media are verified before adoption | [ARCH] (MVP §17 L1203) |
| After a restart the required provider set is restored/admitted and fenced jobs resume on eligible workers; an nv-stx-lb restart never erases plugin state or makes a cancelled job current again | [ARCH] (MVP §17 L1199) |
| Existing objects keep their recorded locations while background jobs rebalance bounded amounts of data within the namespace's approved failure domains | [ARCH] (MVP §12 L973) |
| Provider-managed relocation uses verified copy, generation changes, fencing and current durability/retention guards before old allocations are released; no plugin migration framework is added | [ARCH] (MVP §6 L442) |
| Emergency segment-inspection tools are kept, but rebuilding policy, ACL and deletion state from raw fragments is not a guaranteed recovery method; independent database snapshots are preserved | [ARCH] (MVP §11 L812) |

### 3.27 Local and remote execution parity

| Rule | Tag |
|---|---|
| Local (same-DPU IPC) and remote execution sit behind the same request, validation and completion contract | [ARCH] (MVP §4 L288) |
| Both transports preserve authorization, checksums, upload framing/signatures/trailers, final-validation permits, retention/writer fencing, durable protection receipts and publication rules | [ARCH] (MVP §12 L938) |
| Local handoff completion is not a durable acknowledgment | [ARCH] (MVP §12 L938) |
| Restarting or draining one role never assumes the other role's work or DMA has stopped | [ARCH] (MVP §12 L938) |
| Storage⇄storage replica writes carry a SEAM-14 `CapKind::ReplicaWrite` capability (§3.22) and return a durability receipt only after the flush boundary; message shapes are SEAM-08 | [ARCH] (MVP §9 L595); shape [PROPOSED] |
| An nv-stx-lb restart does not erase storage, lock or multipart state | [ARCH] (MVP §3 L236) |
| Bounded per-role queues and backpressure keep a slow local storage process from exhausting ingress memory | [ARCH] (MVP §12 L938) |

### 3.28 Outbox events emitted by IO

Envelope, ordering, partitioning and the event-class names are SEAM-03 §3.6.6 (type `nvstx.<class>.v1`); IO
uses those class names, and the payloads below are [PROPOSED] minimal sets. No event carries object content;
all are namespace-scoped [ARCH] (MVP §14 L1005; MKT §3 L84).

| Event class (SEAM-03) | Emitted at | Payload | Consumers |
|---|---|---|---|
| `object.committed` | W6 | bucket, key, generation, public versionId, length, checksums, release state, `CommitId`, lineage ref | `object.committed` hooks (SEAM-16), CP-001, CP-005, hint invalidation |
| `object.delete-marker` | delete commit | bucket, key, generation, versionId | same |
| `object.version-deleted` | permanent deletion | bucket, key, generation, versionId | same |
| `object.metadata-changed` | rich or system metadata mutation (§3.20) | bucket, key, generation, changed field ids | `object.metadata-changed` hooks, indexes |
| `object.tags-changed` | tag mutation (§3.20) | bucket, key, generation | hooks, indexes, CP-005 |
| `upload.initiated` / `upload.completed` / `upload.aborted` | Create / Complete / Abort | upload id, bucket, key; generation (completed) | hooks |
| `routing.invalidate` | W6 and delete commits; MT5 apply | bucket, key, generation; for MT5: subject, old/new protection generation | hint invalidation (SEAM-11), CP-005, placement aggregates (SEAM-18) |
| `object.release-changed` | disposition transition | bucket, key, generation, new SEAM-16 `ReleaseState` | hooks, CP-005 |
| `metering.evidence` | in the same transaction as W6, delete commit, UploadPart / UploadPartCopy part commit, Complete/Abort and permanent deletion | payload owned by SEAM-25 §3.8; at part commit the `storage.staged` delta `+P` (`+P_new − P_old` on replacement) (SEAM-25 OD-BIL-16) | CP-023 metering, SEAM-21 reconciliation |
| `audit.required` | every publication (W6) transaction, in every namespace (E11, SEAM-18 path T1; since 0.6 the §3.14 E11 rule makes it `required = true` with no namespace audit policy read, `io.object.published`); the other transactions above as SEAM-18 §3.6's `io` family row states for their kinds | SEAM-18 envelope | audit forwarder |

`object.release-changed` is registered in SEAM-03 §3.6.6 (payload: bucket, key, generation, SEAM-16
`ReleaseState`), as are `object.tags-changed` and `upload.initiated`. The class names `object.version-committed`, `object.delete-marker-committed`,
`multipart.completed`, `multipart.aborted`, `placement.changed` and `release.changed` used by earlier drafts
of this document are retired and must not be emitted.

Delivery is at least once and unordered across partitions; consumers use stable IDs and are
idempotent [ARCH] (MKT §2 L60; MVP §14 L1005). Metering and export run outside the commit [ARCH]
(ADMIN §7 L239).

| Rule | Tag |
|---|---|
| Publication feeds the namespace-private transactional outbox, then the durable job coordinator, broker and workers; validated derived output re-enters through the engine's publication path | [ARCH] (MKT §3 L101) |
| Backups preserve deletion markers and policy history, so delete-marker and version-deletion events are never coalesced away | [ARCH] (MVP §14 L1005) |
| Already committed required jobs are never lost by silently dropping events; only an optional observer may declare a lossy diagnostic channel | [ARCH] (MKT §12 L622) |
| Placement aggregates are maintained from committed allocation/publication/reclamation/migration events plus periodic reconciliation, never by scanning manifests on every refresh | [ARCH] (MVP §16 L1123) |
| Metering evidence comes from authoritative lifecycle transitions and outbox records; backend replicas, retries and internal cross-rack traffic are never billed as the same unit as client bytes | [ARCH] (ADMIN §7 L233) |

### 3.29 Named failpoints

Compiled only with the `dev-failpoints` feature and armed only through the PDK fault API on resources the
development session owns [ARCH] (MVP §20 L1536; PDE §6 L131). Names are stable identifiers [PROPOSED].

| Failpoint | Location |
|---|---|
| `io.w1.after_reserve` | after quota/staging reservation |
| `io.w2.mid_stream` | after N windows received |
| `io.w3.after_transform_window` | after a window is encoded |
| `io.w4.after_local_receipt` | local copy durable, remote pending |
| `io.w4.after_all_receipts` | `DataDurable` |
| `io.w4.after_manifest_staged` | `ManifestStaged` |
| `io.w5.after_validate` | receipts collected, transaction not opened |
| `io.w6.before_commit` | transaction built, not committed |
| `io.w6.after_commit_before_reply` | committed, no response sent |
| `io.w7.after_ack` | response sent. On the one-sync path it fires after the 200 and before the background publication, so it precedes W6 there. Armed per key prefix: `NVSTX_BED_FAILPOINTS=io.w7.after_ack=<prefix>`; an armed key's publication is held and never sent. Compiled only with storage `dev-failpoints` + `bed-config-source`; unarmed behaviour unchanged; E11 unchanged [PROPOSED] (#1661) |
| `io.r6.after_first_byte` | first response bytes emitted |
| `io.mpu.complete.after_commit` | Complete committed, no response |
| `io.reuse.after_pin_before_commit` | reuse pin held |
| `io.maint.after_copy_before_apply` | MT3/MT4 done, MT5 not run |
| `io.maint.after_apply_before_retire` | MT5 done |
| `io.gc.after_retiring_before_reclaim` | coordination record retiring |

### 3.30 Defaults and limits

| Item | Value | Tag |
|---|---|---|
| Maximum object size | 50,000 GiB (53,687,091,200,000 bytes, about 48.8 TiB) | [ARCH] (MVP §8 L578; CHECK §External Anchor Table L221) |
| Multipart | 10,000 parts; 5 MiB..5 GiB per part except the final part | [ARCH] (MVP §8 L578) |
| Object key | ≤ 1,024 bytes, exact byte order | [ARCH] (MVP §8 L580; §7 L528) |
| DeleteObjects | ≤ 1,000 keys, per-object results | [ARCH] (MVP §7 L522) |
| Single PUT limit | SEAM-07 | [ARCH] (MVP §8 L578) |
| Initial fixed dedup chunk | 1 MiB (evaluation value) | [ARCH] (MVP §10 L633) |
| Segment file size | 256 MiB..1 GiB (evaluation, SEAM-04) | [ARCH] (MVP §5 L373) |
| Default protection | 3 replicas; 4+2 EC in M2 | [ARCH] (MVP §11 L772) |
| Baseline record target without CP-009 | 1 MiB; maximum = SEAM-04 `max_record_payload` (default 4 MiB, ≤ 16 MiB per pool) | [PROPOSED] (OD-IO-07; SEAM-04 §3.22) |
| Manifest page bound | ≤ 509 entries (SEAM-04 32 KiB page) | [PROPOSED] (OD-IO-08) |
| Inline manifest threshold | ≤ 16 extents, held in the `StagingLease` record and written by the commit transaction | [PROPOSED] (OD-IO-03 (a), OD-IO-08) |
| Commit transaction keys | ≤ 64 + declared inline indexes | [PROPOSED] |
| Commit conflict retries (all publications; guards re-evaluated each attempt) | 3 | [PROPOSED] (OD-IO-14) |
| Staging lease / heartbeat | 300 s / 30 s | [PROPOSED] (OD-IO-15) |
| Read pin lease / node-local maximum | 60 s / 15 min | [PROPOSED] (OD-IO-13) |
| Reclamation delay | 1 h, never below max read pin + clock uncertainty | [PROPOSED] |
| Capability TTL / revalidation interval | SEAM-14 `ttl_ms` (default 30 s, maximum 300 s, holder-relative) / ≤ 5 s and at every manifest page and credit grant | [PROPOSED] (SEAM-14 §3.15; OD-IO-06 = SEAM-14 OD-AUZ-07) |
| Final-validation permit wait after last window | SEAM-08 §3.18 (default 30 s, relative, on the worker's monotonic clock); no wall-clock permit expiry | [PROPOSED] (SEAM-08) |
| Ambiguity reconcile deadline | 30 s | [PROPOSED] |
| Recovery sweep interval | 60 s | [PROPOSED] |
| Alternate sources per window on stale location | 2 | [PROPOSED] |
| DeleteObjects per-object parallelism | 16 | [PROPOSED] (OD-IO-10) |

### 3.31 Coverage rows and contract families that bind IO

| Source row | What it requires of this seam | Stage | Tag |
|---|---|---|---|
| API-B10 immutable version, upload and publication | S3 upload/commit/retry methods plus canonical operation/manifest-reference and scoped upload/status APIs; internal publication/receipt/pin interfaces keep generation and fencing; no public arbitrary publish or receipt creation | M1 | [ARCH] (COV §2 L42) |
| API-B13 optional transforms | Typed Transform/Codec/Crypto APIs, recorded-representation inspection, new-bucket/copy encryption transitions; candidate reuse never adds an unselected decoder dependency | M1 with all eight combinations; M2 advanced algorithms | [ARCH] (COV §2 L45; §4 L125) |
| API-B17 replication and EC | Protection-policy list/configure/validate/status, replica/EC conversion jobs, under-protection and independent-domain reports; internal `ProtectionProvider` encode/verify/receipt contracts | M1 replicas; M2 EC | [ARCH] (COV §2 L49; ADMIN §9.3 L298) |
| CP-003 bulk jobs | Stable enumeration, per-object canonical mutation, conditional generation, idempotency and fenced result publication; per-object retry/indeterminate outcomes | M1 initial; M2 completion | [ARCH] (COV §4 L103; CPD §3 L109-L111) |
| CP-007 validator | `put.admit`, inspection, `object.pre-publish`, correlation state and exact-candidate receipt contract | M1 | [ARCH] (COV §4 L107) |
| CP-009 deduplication | Write-only chunking/fingerprint lookup and compatible-reuse proposal; GET resolves records without CP-009 | M1 initial, optional | [ARCH] (COV §4 L109) |
| CP-012 EC | Typed protected-record stripe encode/decode, fragment integrity and generation-bound completion; no public raw device API | M2; unsupported discovery before | [ARCH] (COV §4 L112) |
| CP-016 scrub/repair/rebalance | Bounded work discovery/proposal, current protection and source pins, guarded replacement/publication; cancel only where the state machine allows | M1 baseline recovery; M2 advanced | [ARCH] (COV §4 L116) |
| CP-017 GC/compaction | Candidate enumeration, reachability/read/backup/retention guards, generation fencing, bounded relocate/reclaim; no tenant raw-delete API | M1 baseline; M2 advanced | [ARCH] (COV §4 L117) |
| API-P01 hooks and receipts | Published Rust/RPC contracts for invocation, correlation, state, errors and receipt submission, with kernel commit/release verification | M1 initial hooks; M2 streaming/final composition | [ARCH] (COV §5 L131) |
| Framework prerequisites | Scoped object readers, staged output writers, stable enumeration cursors and mutation APIs that recheck current authority | M1 | [ARCH] (CPD §2 L72) |
| C1 interface/format handoff | Versioned `EncodedStore`, `TransformProvider`, `MetadataAuthority`, `FreshnessProvider` and record schemas; baseline raw/no-transform operation stays independently supported | Confidential C1 | [ARCH] (COV §10 L240; CONF §14 L539) |
| Confidential `EncodedStore` | Accepts only encrypted immutable records plus allowed opaque placement data and returns durability receipts and ciphertext with authenticated namespace and record ownership; the baseline accepts raw or transformed records | Next phase | [ARCH] (CONF §1.3 L64; CHECK §Preamble L11) |
| Confidential `TransformProvider` | Baseline supports a no-transform configuration; confidential admission requires qualified encryption and typed private-plaintext/transferable-ciphertext buffers | Next phase | [ARCH] (CONF §1.3 L65; MVP §4 L323) |
| Trust split of `nv-stx-storage` | A protected part builds records, encrypts, optionally compresses/keyed-dedups, builds manifests and authorizes commits; a BF persistence part handles mountpoints, XFS, encrypted records, transfer, EC and reconstruction through `EncodedStore`; same service name and engine code | Next phase | [ARCH] (CONF §1.1 L35; §5.2 L187) |
| FF-011 external tiers | No local eviction before verified destination durability | Future | [ARCH] (COV §6 L173) |
| ADC-004 context caches | A cache acknowledgment never claims S3 durability; uncommitted or partially transferred entries are never visible | Future | [ARCH] (COV §8 L207; FPC §5 L86, L94) |
| Derived index packages | Late workers and reordered upserts are fenced by source/index/binding generations and tombstones; an old record never reappears as current | Future | [ARCH] (FPC §4.1 L66) |
| Contract status | `TransformProvider`, `EncodedStore` (formerly `CiphertextStore`), `CodecProvider` and `ProtectionProvider` are proposed greenfield contracts, not existing code | All | [ARCH] (CHECK §Local Anchor Table L146; MVP §18 L1270) |

## 4 Invariants

| ID | Invariant | Tag and source |
|---|---|---|
| INV-IO-01 | No S3 success for PUT, UploadPart, Complete, COPY or DELETE is returned before its publication commit succeeded and, for data, every required replica/fragment is durable under the declared profile | [ARCH] (MVP §9 L595-L597; §11 L770; MKT §6 L235) |
| INV-IO-02 | No partial object or staged candidate is ever visible to GET, HEAD, LIST or a COPY source | [ARCH] (MVP §9 L595, L601; §18 L1266) |
| INV-IO-03 | Every publication gets a fresh, never-recycled internal generation and manifest identity; restore promotion re-establishes a checkpoint's existing generations unchanged and never assigns a generation to different content (§3.16) | [ARCH] (MVP §6 L494); restore clause [PROPOSED] (SEAM-24 OD-BAK-10) |
| INV-IO-04 | The commit transaction's size is independent of object size | [ARCH] (MVP §6 L496) |
| INV-IO-05 | No plugin callback, remote policy RPC or tenant code runs while the commit transaction is open | [ARCH] (MVP §9 L596; MKT §6 L201, §9 L432) |
| INV-IO-06 | Guards G1..G13 are evaluated inside the commit transaction; authorization uses a conflict-detecting guard, never only a snapshot read | [ARCH] (MVP §9 L596; §6 L498) |
| INV-IO-07 | Concurrent writes to one key serialize at the publication point; conditional requests are checked transactionally | [ARCH] (MVP §9 L601) |
| INV-IO-08 | Transforms run only when installed and selected, in the fixed order; the empty plan needs no dummy provider; `none` is persisted explicitly | [ARCH] (MVP §10 L624-L631; §4 L339) |
| INV-IO-09 | A selected but missing or failed transform, codec, crypto or protection provider yields an explicit error (or an explicitly qualified alternate provider with the same guarantees), never raw/none/weaker fallback | [ARCH] (MVP §10 L619; §11 L756; §18 L1342; §20 L1448; ADMIN §5 L180) |
| INV-IO-10 | Encryption `none` makes no payload KMS call and allocates no DEK, envelope or key-cache entry | [ARCH] (MVP §5 L375; §10 L631; MKT §9 L483) |
| INV-IO-11 | Reads decode only the representation recorded on each record; GET never requires CP-009; missing decoders fail explicitly | [ARCH] (MVP §9 L605; §18 L1342; MKT §6 L244) |
| INV-IO-12 | No byte failing its checksum or AEAD, and no byte of an unauthenticated decrypted buffer, reaches a client | [ARCH] (MVP §9 L609; MKT §6 L244) |
| INV-IO-13 | Record reuse (dedup or metadata-only COPY) happens only within one namespace, one encryption profile/domain including `none`, a compatible retention domain and a matching pinned representation; otherwise a fresh record | [ARCH] (MVP §10 L633; §7 L528; MKT §1 L50; CPD §4 L149) |
| INV-IO-14 | No cross-namespace COPY, reference, reflink, shared chunk or cache reuse exists | [ARCH] (MVP §6 L450; §5 L375; MKT §3 L84) |
| INV-IO-15 | A cross-profile COPY writes independent destination records and clones no envelope or dedup reference | [ARCH] (MVP §9 L590; §18 L1337) |
| INV-IO-16 | Placement is validated by the kernel from current placement: distinct servers, EC domain-loss test ≤ m, current placement generation persisted with receipts | [ARCH] (MVP §5 L363; §11 L795, L808, L810) |
| INV-IO-17 | When required domains/capacity are missing, the write fails admission or data is reported under-protected; never same-rack or fewer copies reported as full protection; never a rack-local ack with deferred cross-rack redundancy | [ARCH] (MVP §11 L770, L808; §12 L914) |
| INV-IO-18 | Ingestion placement never changes durable placement and never creates an extra local copy | [ARCH] (MVP §12 L848, L914) |
| INV-IO-19 | A relayed upload or part is published only after the worker matched the LB permit's length and digest to its own received stream; direct cuObject uploads get equivalent worker-side validation | [ARCH] (MVP §12 L954; §18 L1308) |
| INV-IO-20 | An invalid streaming upload never publishes | [ARCH] (MVP §12 L952) |
| INV-IO-21 | Ambiguous outcomes are reconciled by `CommitId`/upload identity and version state before any replay; mutations are never blindly duplicated | [ARCH] (MVP §9 L597; §12 L954, L971; PDE §5 L115) |
| INV-IO-22 | Recovery reconciles durable receipts with metadata through the explicit crash states and never exposes a partial object | [ARCH] (MVP §9 L601) |
| INV-IO-23 | Abort, expiry and abandonment reclaim only unreferenced staging; cleanup hooks are advisory; abandoned-staging recovery works without a lifecycle binding | [ARCH] (MVP §9 L599; §10 L746; CPD §3 L117) |
| INV-IO-24 | Multipart completion validates the selected ordered candidate and all required receipts, rechecks current security, and references part manifests without moving payloads | [ARCH] (MVP §9 L599; §12 L916; MKT §6 L237) |
| INV-IO-25 | No multipart, lock or publication state is held only in an nv-stx-lb member | [ARCH] (MVP §1 L34; §12 L830, L854) |
| INV-IO-26 | All required validators must Allow the exact candidate; the release decision records the required set and pipeline generation; no API or status edit can fabricate a verdict | [ARCH] (MVP §20 L1509; MKT §6 L226; ADMIN §9.2 L287) |
| INV-IO-27 | After-commit events never veto an acknowledged PUT and are delivered at least once | [ARCH] (MVP §9 L597; MKT §2 L60, §6 L202) |
| INV-IO-28 | A read pins one generation for its whole response; it never switches or splices versions after bytes start | [ARCH] (MVP §6 L494; §12 L964, L971) |
| INV-IO-29 | Usable transfer authority is issued only after authorization, version resolution, release check and `get.admit`/`get.prepare`; the data-serving worker enforces gates itself | [ARCH] (MVP §9 L605, L613; MKT §6 L247) |
| INV-IO-30 | Capabilities carry the full scope of MVP §9 L613 and public version aliases are resolved before issuance | [ARCH] (MVP §9 L613) |
| INV-IO-31 | A stale or partitioned owner (old fence, epoch or lease generation) cannot publish or free a new owner's buffers, even if its I/O completes later | [ARCH] (MVP §7 L568-L570; §18 L1303) |
| INV-IO-32 | Retention defaults and explicit retention are written atomically with the version; every destructive path checks current protection through the SEAM-06 protocol | [ARCH] (MVP §7 L550) |
| INV-IO-33 | Reclamation requires a kernel recheck of reachability, retention/holds, read/upload/backup pins and current generations in the authoritative transaction; planners have no deletion authority | [ARCH] (MVP §10 L746-L748; CPD §4 L157) |
| INV-IO-34 | Reuse pins and GC retirement use one coordination record with a live generation; a writer losing the race writes a fresh record | [ARCH] (MVP §10 L750) |
| INV-IO-35 | Repair, rebuild, rebalance, compaction and conversion persist and verify new protection and commit a new generation before old locations are released; the last valid protection set is never dropped | [ARCH] (MVP §6 L442; §11 L772; §17 L1199, L1205; CPD §4 L156) |
| INV-IO-36 | Maintenance uses the same scoped placement and persistence interfaces as foreground I/O | [ARCH] (MVP §17 L1199) |
| INV-IO-37 | Local IPC and remote transport have identical semantics; local handoff completion is not a durable acknowledgment | [ARCH] (MVP §4 L288; §12 L938) |
| INV-IO-38 | Plugin success, cache acknowledgment or RDMA completion never counts as durability | [ARCH] (MVP §9 L593; §20 L1550; MKT §6 L235; FPC §5 L94) |
| INV-IO-39 | No buffer is reused until outstanding DMA completed or was safely fenced; worker death or cancellation is not completion | [ARCH] (MVP §9 L613; §18 L1333; MKT §5 L188; §12 L612) |
| INV-IO-40 | No object is buffered whole to route or verify it; record, part and window sizes are independent; lengths use checked 64-bit arithmetic | [ARCH] (MVP §12 L952; §18 L1231; §8 L582) |
| INV-IO-41 | GC never discards source data or log ranges still needed by an unfinished backup checkpoint | [ARCH] (MVP §14 L1007) |
| INV-IO-42 | Single-node development never fabricates independent replicas, EC domains or voters; receipts report one failure domain | [ARCH] (MVP §3 L232; §11 L762) |
| INV-IO-43 | nv-stx-lb never opens a metadata write transaction, issues a durability receipt or publishes; all publication runs in nv-stx-storage's IO engine | [PROPOSED] (from MVP §12 L880, L854) |
| INV-IO-44 | For one `CommitId`, commit and abandonment are mutually exclusive: both write the candidate's exclusion key (§3.7), so CP-019 conflict detection admits exactly one | [PROPOSED] |
| INV-IO-45 | Version order at a key is commit order, never generation numeric order | [PROPOSED] |
| INV-IO-46 | Core object operations and mandatory checks work with zero bucket bindings, through a cached empty plan with no worker RPC | [ARCH] (MVP §7 L530; MKT §12 L600) |
| INV-IO-47 | Quota is reserved before work is accepted; concurrent gateways cannot double-spend; claim, complete, abort, timeout and recovery are idempotent | [ARCH] (MVP §6 L458; ADMIN §6 L214) |
| INV-IO-48 | Missing required audit or validation evidence prevents success | [ARCH] (MVP §12 L854) |
| INV-IO-49 | A pending or denied (quarantined) version releases no content through ordinary GET, ranges, COPY source, accelerated reads or exports; only a validated receipt plus an authorized transition releases it; removing a scanner never marks it clean | [ARCH] (MKT §7 L259, L261) |
| INV-IO-50 | No cancellation or management action invents successful durability, releases retained protection, drops the last valid copy or reclaims a live buffer early | [ARCH] (ADMIN §4 L151; §9.3 L299) |
| INV-IO-51 | Live metrics, telemetry, the console and external monitoring never block storage, discard required audit records or enter the durability/availability path | [ARCH] (MVP §16 L1169; §18 L1313) |
| INV-IO-52 | A transaction conflict on any guard key is retried with full guard re-evaluation and is never reported as a precondition failure | [PROPOSED] |
| INV-IO-53 | Every `ObjectVersion.representation.pipeline_digest` is the §3.12 pipeline digest of the bucket's pinned selection at publication, computed only by `nv_stx_object_io::pipeline::digest::pipeline_digest`, never a constant, a placeholder or a digest of anything else | [PROPOSED] (0.3) |
| INV-IO-54 | (0.5) A PUT publishes under the generation its token binds. The storage kernel adopts at W1 the `PutTarget.generation` that the PUT token binds and never mints, substitutes or falls back to its own. A PUT with no generation, with one that differs from the token's, or with one naming a committed version at the key is refused (SEAM-08 INV-RPC-37; SEAM-14 §3.15 step 5; `IO_GENERATION_EXISTS`). A version at the generation whose `commit_id` equals the candidate's own `CommitId` is the attempt's own commit and goes to the INV-IO-21/22 reconcile, never to `IO_GENERATION_EXISTS` | [PROPOSED] (0.5; XO ruling X7 (a), 4 November 2026); fresh generation per publication [ARCH] (MVP §6 L494) |

For an alg-2 permit (SEAM-08 bit 18), G12 matches the permit's length and CRC-32C against the worker's own received stream, and the verdict's digest, and so field 21 `payload_sha256`, stays the engine's own SHA-256: an alg-2 permit changes what binds the lb's bytes to the worker's, never what the version records. [PROPOSED] (code #1115)

[PROPOSED] (#1099, B3; lane nv-stx7) **An unresolved `Current` GET (SEAM-08 §3.10).** INV-IO-29's order at the worker is unchanged: authorization (the lb's decision, then the worker's capability and currency checks), resolution R1, release check, `get.admit`/`get.prepare`, `authorize_read`. For a GET, the lb no longer resolves before the `Dispatch`: R1's snapshot is the worker's admission snapshot, one timestamp for currency, guards and resolve (with #1079). An unresolved GET's miss (no head, an empty current, a delete marker) is `IO_NOT_FOUND`, rendered the same as today's concealed miss (`NoSuchKey`; HEAD status only). The generation the worker resolves is pinned for the whole response (INV-IO-28). On the resolved GET and COPY-source paths, the lb's `ResolvedHead.etag` is the plan's ETag (`relay.rs`, `copy.rs`; H2), with no wire change.

## 5 Versioning and compatibility

| Rule | Tag |
|---|---|
| `nv-stx-object-io` exposes `pub const SEAM_VERSION: &str = "0.1";` equal to this document's version | [PROPOSED] (brief convention) |
| Every IO-owned persisted structure (staged candidate, manifest root/page logical schema, protection receipt, release decision, maintenance proposal, outbox payloads) and every IO-owned RPC field set (capability; the permit is SEAM-08's) carries a `schema_version: u16` | [ARCH] principle (MVP §4 L339: version formats from the first stored object); `schema_version: u16` field form [PROPOSED] |
| Unknown required fields, unknown representation tags, unknown protection layouts and unknown publication profiles are rejected; never stripped or read as `none` | [ARCH] (MVP §4 L333, L339) |
| A node that cannot interpret a staged candidate written by a newer schema must not publish or abandon it; it leaves it to a capable executor and reports the gap | [PROPOSED] |
| Optional fields are additive within a minor version; a new required field, guard, crash state or ack rule is a major version and needs a cluster-wide capability negotiation (SEAM-08) before use | [PROPOSED] |
| Hook positions are additive; removing or moving a position is a major change and needs SEAM-16 agreement | [PROPOSED] |
| Failpoint names are stable; retired names are marked "Retired", never reused | [PROPOSED] |
| Confidential extension reuses this protocol with stronger implementations; it adds no second commit protocol inside S3 handlers and no fork of the engine | [ARCH] (MVP §4 L318, L341; CONF §1 L21) |
| Plugin changes carry the warning-only rule: no historical scans, automatic migration, old-decoder retention or rollback machinery in IO | [ARCH] (MVP §20 L1452-L1460; PDE §5 L107; DIST §5 L140; CPD §7 L296) |
| Commit/read hook semantics, required-capability negotiation and the record/envelope extension strategy are pinned during M0 | [ARCH] (MVP §23 L1688) |
| Shared record and RPC versions permit staged rollout; unsupported required format/security capabilities fail explicitly; a confidential prototype uses the real M1 object, identity and KMS contracts, never mock storage semantics | [ARCH] (CONF §1.3 L74; §1.4 L80) |
| Requests and jobs pin the effective configuration generation; schema/choice work stays out of the per-object/RDMA path | [ARCH] (PCFG §4 L93; §5 L111; §7 L212; MVP §15 L1061) |
| Encryption-contract changes use the new-bucket-and-copy path, not a format migration | [ARCH] (MVP §10 L655) |
| Golden fixtures for every schema version stay in `schemas/records/fixtures/io/` and are replayed by CT-IO-02 | [PROPOSED] |

## 6 Failure semantics

IO error codes are registered in `schemas/errors/io.v1.toml` (SEAM-20 §3.4). SEAM-20 owns the taxonomy, the
retry classes and the final S3/HTTP mapping. This table is the single copy of the IO classification (0.4): SEAM-05
names each code and proposes its Kind (a SEAM-20 §3.3 public code) and Retry (§3.10 `RetryClass` names, the default
first, then any other allowed class), and SEAM-20 0.21 §3.6 accepts the table as written, with no override row.
Every row's effect is its kind's §3.3 default: `outcome_unknown` gives `unknown`, and every other kind here gives
`none`. The `IO_COMMIT_AMBIGUOUS` row's `ReconcileRef` is the SEAM-20 `Commit` variant, naming the candidate's
`CommitId` (SEAM-20 INV-ERR-13); its first raise site (D9-3/D9-4) tests it. The S3 column is the SEAM-20 §3.20 rendering of the kind (per-code overrides there win) [PROPOSED, final at
the M0 freeze with SEAM-20 and SEAM-07].

Ordinals (0.4) [PROPOSED]:

- A row's position in this table is its ordinal in domain `0x05`: row 1 is ordinal 1.
- 0.4 fixes the order. The `IO_GENERATION_EXISTS` insertion at position 20 is the last insertion, made before any IO
  code was registered.
- From 0.4 on, a new code is appended at the end. A row is never deleted, renamed or moved, and a withdrawn code
  stays as a Retired row whose ordinal becomes a `[[reserved]]` ordinal of the fragment.
- `Registered` names what the fragment does with the row:
  - `0.4`: registered at its ordinal since SEAM-05 0.4.
  - `0.5`: registered at its ordinal since SEAM-05 0.5 (`IO_NOT_RELEASED`, ordinal 23, for X5-c3).
  - `1.0`: appended and registered on the frozen 1.0 document (`IO_SELECTION_MOVED`, ordinal 31, S4.7 folder ACL
    slice B).
  - `held`: classified, not yet registered. The ordinal is kept for this code alone (SEAM-20 §3.6 "held rule"). The
    code is registered only at that ordinal, in the change that adds its first raise site.
  - `reserved`: retired. The ordinal is never registered.
- A raise site can name only a registered code, because a held code has no generated constant.
  `crates/nv-stx-errors/tests/ct_err_02_io_seam05_table.rs` reads this table and compares every row with the
  registry (CT-ERR-02).

| Code | Meaning | Kind | Retry | Registered | S3 mapping (SEAM-20 §3.20) | Client-visible effect |
|---|---|---|---|---|---|---|
| `IO_ADMISSION_REJECTED` | Quota, staging, buffer or worker admission refused | `overloaded` | `backoff` | 0.4 | 503 `SlowDown` | nothing staged |
| `IO_PROTECTION_UNSATISFIABLE` | Required domains/capacity unavailable | `insufficient_capacity` | `backoff`, `after_change` | held | 503 `ServiceUnavailable` | nothing published |
| `IO_PROTECTION_INVALID` | G8: a protection receipt is incomplete, has a member on a fenced node, or its placement generation is stale | `fenced` | `refresh` | held | internal refresh, then 503 `ServiceUnavailable` (server-instance fence) | nothing published |
| `IO_PROVIDER_MISSING` | Selected transform/protection provider absent | `plugin_missing` | `after_change` | held | 503 `ServiceUnavailable` (SEAM-20 OD-ERR-05) | explicit error, no fallback |
| `IO_PROVIDER_FAILED` | Selected transform/protection provider failed | `provider_unavailable` | `after_change`, `backoff` | held | 503 `ServiceUnavailable` (SEAM-20 OD-ERR-05) | explicit error, no fallback |
| `IO_DECODER_UNAVAILABLE` | Recorded codec/suite has no provider | `plugin_missing` | `after_change` | held | 503 `ServiceUnavailable` per SEAM-20 (`plugin_missing`, OD-ERR-05) | explicit error |
| `IO_PERMIT_MISMATCH` (Retired) | Not registered: a permit that does not match is raised by the SEAM-09 matcher as `TR_PERMIT_MISMATCH` (RPC `PERMIT_MISMATCH`); S3 mapping per SEAM-20 §3.6 and SEAM-07 | - | - | reserved | - | candidate abandoned |
| `IO_PRECONDITION_FAILED` | Conditional head check failed | `revision_conflict` | `no` | 0.4 | 412 `PreconditionFailed` | nothing published |
| `IO_PUBLISH_CONFLICT` | Commit conflict after bounded retries | `overloaded` | `backoff` | 0.4 | 503 `SlowDown` (nv-stx-lb does not retry, SEAM-20 §3.10) | nothing published |
| `IO_FENCED` | Stale epoch, writer fence or lease | `fenced` | `refresh` | held | 409 `OperationAborted` (documented retryable conflict, SEAM-06); 503 `ServiceUnavailable` when the fenced party is a server instance | nothing published |
| `IO_AUTHZ_CHANGED` | Authority revoked between admission and commit | `permission_denied` | `no` | held | 403 `AccessDenied` | nothing published |
| `IO_VALIDATION_DENIED` | Required gate result: denied | `gate_rejected` | `no` | held | 403 `AccessDenied` + product extension per SEAM-07 | nothing published (validate-before-publication) |
| `IO_VALIDATION_INDETERMINATE` | Required gate result: indeterminate | `gate_indeterminate` | `after_change` | held | 403 `AccessDenied` + product extension per SEAM-07 | nothing published (validate-before-publication) |
| `IO_VALIDATION_INCOMPLETE` | Required gate result: incomplete | `gate_indeterminate` | `after_change` | held | 403 `AccessDenied` + product extension per SEAM-07 | nothing published (validate-before-publication) |
| `IO_PIPELINE_REVOKED` | Binding/provider generation revoked | `stale_generation` | `refresh` | held | 503 `ServiceUnavailable` | nothing published |
| `IO_REUSE_LOST` | G9: a reuse pin no longer holds (record retiring or live generation moved) | `stale_generation` | `refresh` | held | none: internal re-encode into a fresh record; 503 `ServiceUnavailable` only if the refresh fails | nothing published until re-encoded |
| `IO_QUOTA` | Reservation missing or insufficient at commit | `quota_exceeded` | `after_change` | held | 403 `QuotaExceeded` (SEAM-20; OD-S3-10) | nothing published |
| `IO_RETENTION_PROTECTED` | Object Lock retention or legal hold blocks deletion | `retention_protected` | `no` | held | 403 `AccessDenied` | nothing deleted |
| `IO_CANDIDATE_ABANDONED` | Candidate abandoned before commit | `internal` | `client_restart` | 0.4 | 500 `InternalError` | nothing published |
| `IO_GENERATION_EXISTS` | A PUT's token-bound generation already names a committed version at the key: found by the W1 point read, or by the E2 expected-absent write at W6 (INV-IO-54, 0.5). A version carrying the candidate's own `CommitId` is reconciled instead. "Exists" means committed: an abandoned attempt's generation is not detectable by storage (its `StagingLease` is keyed by `staging_id`), so its uniqueness rests on the nv-stx-lb kernel's ≥ 128-bit aws-lc-rs CSPRNG mint plus the PUT token's binding and expiry (XO ruling, 4 November 2026); storage-side detection of abandoned-attempt reuse is SEAM-03 OD-MD-34 | `internal` | `no` | 0.4 | 500 `InternalError` | nothing published; logged as a security event (`tracing::error!` with the SEAM-18 log fields, no new audit kind); the generation is never re-issued or retried |
| `IO_COMMIT_AMBIGUOUS` | Outcome unknown after reconcile deadline | `outcome_unknown` | `reconcile` | 0.4 | 500 `InternalError` (never success) | maybe committed (effect `unknown`); retries reconcile |
| `IO_NOT_FOUND` | No such key/version/upload. (0.5) `IO_NOT_FOUND` is never listed in the `x-nv-stx-error-code` header, so a concealed miss and an own-scope miss render the same (SEAM-20 INV-ERR-06) | `not_found` | `no` | 0.4 | `NoSuchKey`/`NoSuchVersion`/`NoSuchUpload` | none |
| `IO_NOT_RELEASED` | Version pending/denied release | `not_released` | `after_change` | 0.5 | 403 `InvalidObjectState` (SEAM-20 §3.20; extension per SEAM-07) | none |
| `IO_INTEGRITY_FAILURE` | Checksum/AEAD failure on all usable sources | `integrity_failure` | `after_change` | 0.4 | 500 `InternalError`; scrub/repair proposal raised | no bad bytes released |
| `IO_STALE_LOCATION` | Hint or location stale (internal) | `stale_generation` | `refresh` | held | none | refreshed transparently |
| `IO_STREAM_TERMINATED` | Failure after response bytes started | `transport_failure` | `client_restart` | 0.4 | connection aborted | never a different version spliced |
| `IO_CROSS_NAMESPACE` | Foreign identifier, rendered through the SEAM-20 concealment table | `not_found` | `no` | held | no disclosure (`NoSuchBucket`/`AccessDenied` per SEAM-07) | none |
| `IO_LIMIT_EXCEEDED` | Part number/size/object size limit | `limit_exceeded` | `no` | held | `EntityTooLarge`/`EntityTooSmall`/`InvalidPart`/`InvalidArgument` | none |
| `IO_CAPABILITY_INVALID` | Expired, revoked or out-of-scope capability; the kernel re-issues it on refresh | `fenced` | `refresh` | held | internal refresh, then 503 `ServiceUnavailable` (SEAM-20 `fenced`, server-instance override) | none |
| `IO_MAINTENANCE_REJECTED` | Proposal failed validation or apply guards; the planner replans on refresh | `state_conflict` | `refresh` | held | none (management status) | no data change |
| `IO_SELECTION_MOVED` | (S4.7 folder ACL slice B, nv-stx's ruling of 16 November 2026) G3 `HeadIs(Selection)`: the head the W6 transaction read for update no longer selects what the PUT, COPY destination or multipart Complete was authorized on (SEAM-08 `PutTarget.expected_head`, `CompleteTarget.expected_head`; a pinned Complete never takes an answer before W6); client conditions are evaluated first, so a failing `If-None-Match`/`If-Match` stays `IO_PRECONDITION_FAILED`. Never 412 (INV-IO-52) and never retried in the commit loop as a guard-key conflict; nv-stx-lb decides once more on a fresh policy read, then answers it | `stale_generation` | `refresh` | 1.0 | 503 `ServiceUnavailable` | nothing published; the candidate is abandoned through its `PublicationMarker` |

Retry and timeout rules:

| Rule | Tag |
|---|---|
| Error translation never publishes success or reclaims buffers still owned by a device | [ARCH] (MVP §4 L292) |
| A restart does not establish whether an earlier timed-out write committed; reconcile before any replay | [ARCH] (PDE §5 L115; DIST §2.1 L59) |
| Re-selection of a worker is allowed before payload execution; after bytes start only same-version recovery or termination | [ARCH] (MVP §12 L971) |
| After RDMA starts, no retry into an overlapping client descriptor until the previous DMA completed or was fenced; a failed ingress is not assumed to have cancelled a remote DMA | [ARCH] (MVP §12 L971) |
| DeleteObjects reports partial failure per key; one failed key never invents all-or-nothing results | [ARCH] (MVP §7 L522; CPD §3 L111) |
| Placement-hint or load-estimator failure is loss of an optimization; metadata quorum loss, expired key leases or loss of namespace authority are consistency failures and never fall back | [ARCH] (MVP §12 L969) |
| Emergency external containment is handled as a node/device failure under this durability protocol, never as a fabricated successful drain | [ARCH] (NVI §4 L146) |
| Planned maintenance stops admissions, checks replica/EC/quorum and rack-survival constraints and drains or fences in-flight IO before the platform owner acts | [ARCH] (NVI §4 L146) |
| A key-service outage fails new unwraps closed; raw-path IO is unaffected | [ARCH] (MVP §10 L645; §18 L1342) |
| A request beyond a documented protocol limit gets a precise S3 error, never truncation, integer overflow or partial success | [ARCH] (MVP §8 L584) |
| No cancellation through a management route, job or lifecycle action invents successful durability or releases retained protection | [ARCH] (ADMIN §4 L151) |
| Lifecycle-plugin failure only delays eligible expiry and reports lag, never premature deletion; every lifecycle action rechecks eligibility, trusted time, legal hold, retention, writer fencing and current object identity | [ARCH] (CPD §3 L117) |
| Backup-provider loss exposes lag and invokes core protection policy; it never falsely advances a checkpoint or drops required source history | [ARCH] (CPD §3 L123) |
| An enabled required bucket hook with no admitted runtime rejects or queues under its declared policy; it never disappears from the PUT/GET pipeline | [ARCH] (CONF §14 L557) |

## 7 Security and isolation

| Rule | Tag |
|---|---|
| Every record, segment, chunk, manifest, EC group, reference, pin and cache entry has exactly one namespace owner; ownership is verified on every open, read, recovery and publication | [ARCH] (CPD §1 L61; MVP §5 L363; §6 L413) |
| Namespace scope comes from kernel-verified authority, never from a caller-supplied prefix, header, route hint or capability field alone | [ARCH] (MVP §6 L387; §12 L874) |
| Protocol parsing is replaceable; authorization, operation identity, mutation guards and durability acknowledgments are kernel-owned and cannot be replaced by tenant code | [ARCH] (MVP §7 L504; ADMIN §5 L176) |
| Execution workers revalidate capability, current authority and commit guards instead of trusting nv-stx-lb | [ARCH] (MVP §12 L874) |
| `EncodedStore`, EC, scrub and repair see raw or transformed records with opaque IDs; never S3 names, DEKs or decrypt callbacks | [ARCH] (MVP §4 L335; §18 L1325) |
| TLS parsing, authorization, optional transforms, sensitive indexes and working keys stay on the object-execution side | [ARCH] (MVP §4 L335) |
| Records are plaintext when encryption is `none`; the product claims no at-rest confidentiality for them; checksums and TLS do not imply encryption | [ARCH] (MVP §10 L649; CPD §6 L275) |
| Plaintext RDMA payloads need the authenticated isolated fabric and selected transport protection; mutual TLS protects control only | [ARCH] (MVP §12 L956) |
| No public arbitrary publish, receipt creation, raw delete, filesystem path or DMA authority exists in any management API | [ARCH] (COV §1 L25; §2 L42) |
| Trusted providers (CP-014, CP-019, CP-018, CP-011) are in the TCB: their receipts are qualified assertions, not proofs against malicious code; the kernel still controls final authority, publication, retention/fencing and buffer lifetime | [ARCH] (MVP §20 L1440; CPD §2 L79; §4 L154; CONF §1.3 L76) |
| Plugin workers receive only granted logical windows or scoped readers; never raw buffers of another namespace, host pointers or rkeys | [ARCH] (MKT §6 L231; CPD §4 L165) |
| Arbitrary customer functions never execute in storage workers; pipeline availability is never part of ordinary PUT durability | [ARCH] (AI-DATA-FACTORY §3.4 L91; FUTURE-FEATURES FF-004 L78) |
| Errors and responses never disclose foreign names, contents or metadata on cross-namespace attempts | [ARCH] (MVP §18 L1298) |
| A confidential namespace never shares records or references with any other namespace, including a same-tenant baseline namespace | [ARCH] (CONF §1.2 L50) |
| Arbitrary processing transforms never replace signed PUT bytes or change a normal GET while keeping the original ETag/checksum; selected compression/encryption are reversible storage operations | [ARCH] (MKT §1 L46) |
| The object engine owns final S3 publication and mandatory guards; there are no tenant `dlopen` hooks | [ARCH] (MKT §3 L114; MVP §20 L1448) |
| Control transports carry scoped capabilities with validated identity and immutable version; no raw client secret key is distributed | [ARCH] (MVP §12 L874) |
| Before transfer submission and before final publication, the broker verifies invocation purpose, immutable source identity, writer ownership, registered extent and current fence | [ARCH] (MKT §9 L440) |
| A storage worker that discards or corrupts records produces detection or unavailability, not disclosure; storage acknowledgments cannot prove indefinite retention by a malicious operator | [ARCH] (CONF §2 L94; §5.2 L200) |
| A tenant processing package cannot replace authentication, metadata isolation or the kernel's retention/durability enforcement | [ARCH] (ADMIN §5 L176) |
| `KeyProvider` admits only selected consumers; raw storage makes no unused data-key call | [ARCH] (ADMIN §9.4 L316; MVP §10 L617) |
| Confidential profile: qualified encryption is required before data or sensitive metadata leaves protected execution; unavailable required confidential processing fails explicitly with no plaintext fallback; baseline raw storage cannot acquire a confidential label | [ARCH] (CONF §1 L17-L19; §14 L607) |

Never crosses this seam: customer bytes from one namespace into another namespace's records or buffers;
DEKs or envelopes into `EncodedStore`; S3 names into persistence; raw TiKV/PD credentials into
nv-stx-lb or plugins; unvalidated payloads into a published version.

## 8 Performance and resource budgets

| Item | Statement | Tag |
|---|---|---|
| No per-chunk RPC | Transforms, EC and I/O are typed in-process calls; no per-chunk REST/RPC hop | [ARCH] (MVP §3 L177; CPD §5 L202) |
| Empty plan | Cached; no worker RPC, body copy or marketplace lookup | [ARCH] (MKT §12 L600) |
| Routing lookups | Reuse the GET's authoritative manifest lookup; no second TiKV lookup for routing; batch chunk-location resolution per window | [ARCH] (MVP §12 L884) |
| Pipelining | Disk I/O, verification, crypto, decompression and network are pipelined with backpressure at every stage | [ARCH] (MVP §18 L1231) |
| Counters | Per-worker counters batched; no network message, TiKV mutation or contended global counter per I/O | [ARCH] (MVP §16 L1137) |
| PUT telemetry | Separate upload-relay bytes from replica/EC traffic; record local-selection/remote-override reasons, staging pressure, transform time and time to durable acknowledgment | [ARCH] (MVP §16 L1103) |
| Fan-out accounting | Replication/EC fan-out counts every destination transfer | [ARCH] (MVP §16 L1131) |
| Tuning target | ≥ 80% of the narrowest measured stage for a declared large-object workload under the same protection/codec policy | [ARCH] (MVP §18 L1239), an acceptance criterion, not a benchmark |
| Configuration | Schemas compiled and options resolved outside the S3/RDMA path; workers use typed configuration cached by generation | [ARCH] (MVP §15 L1061; PCFG §5 L111) |
| Metadata transactions per small PUT | `StagingLease` create at `Reserved` (may share the SEAM-21 reservation transaction), `StagingLease` update at `ManifestStaged` (inline manifest ≤ 16 extents) and 1 commit transaction; measured in M0 | [PROPOSED] (OD-IO-03 (a)) |
| Metadata reads per GET first byte | 1 consistent read for head, version and first manifest page | [PROPOSED] |
| Durability claims | Never remove durability or authorization to improve a benchmark | [ARCH] (MVP §1 L47) |
| BF3 compression | Arm CPU time budgeted for LZ4 compression; DOCA used for LZ4 decompression; BF4 support queried and measured | [ARCH] (MVP §2 L70) |
| Hook paths | Metadata-only hooks keep the eligible direct path; asynchronous observers add a bounded outbox record in the commit and use separate queues and reservations | [ARCH] (MVP §20 L1519; MKT §12 L601-L602) |
| Buffers | Bounded reusable registered buffer pools, scatter/gather I/O and batching; no allocation or registration per object | [ARCH] (MVP §18 L1229) |
| Optional services | No invocation on ordinary S3 requests when unselected | [ARCH] (FPC §2 L42) |
| Adapter cost | Extension-contract adapters add no mandatory hop or witness call to the baseline data path; the adapter path is measured against the direct path | [ARCH] (CONF §14 L539; MVP §18 L1325) |

## 9 Stage applicability

The single development card is the fsp01 BlueField-3 B3220 (16 Arm cores, 32 GB, DOCA 3.5.0098 since 1 November 2026, operator decision D26). Its data
XFS at `/mnt/kingston1tb` is a host NVMe exported over NVMe-oF/RDMA: usable for development, but it does
not meet MVP §1 constraint 3 and must be labelled development-only; it cannot qualify the device flush
boundary, power-loss behaviour or DPU-owned storage. The card's clock drifts by more than a year after
reboot and must be set before any lease, retention or reclamation-delay test. Runs carry a `card-guard`
heartbeat timeout and pull back only on a throttle signal; there is no run-length cap (operator decision,
1 November 2026 (D25)). The p0/p1 port-to-port loopback can exercise RDMA code paths on one card but is never
evidence of remote or independent nodes. The DPU-owned boot NVMe (behind the SoC's own PCIe) could host a
disposable development XFS area only with the operator's approval; even then one card is one failure domain.

Stage framing [ARCH]: early raw storage need not wait for billing, EC, optional transforms or full Windows
conformance, and those features keep their release gates (MVP §21 L1566; PDE §7 L151; CPD §5 L200). The
development stack runs the real LB/storage/agent roles, XFS and TiKV pools, manifests, receipts,
publication, outbox/jobs, recovery and fencing, and its development mode is never a second permissive S3
implementation (PDE §2 L35; §3 L64). After M0 the kernel critical path validates key-release authority,
immutable record/recovery interfaces, transactional publication/fencing, protected cross-node data and
canonical S3 operations before protected customer data is stored (MVP §21 L1584). The first MVP is never
represented as the complete production specification: EC, continuous recovery, full BF4/Rubin
qualification and 64-node operations remain required later (MVP §1 L42); full EC, Windows ACL conformance
and other M2 capabilities keep their later gates, and first-party bucket plugins get no undocumented
privileged API (MKT §16 L720; PDE §7 L153).

| Stage | What is frozen, built or qualified for SEAM-05 | Provable on fsp01 (one BF3) | Needs more hardware |
|---|---|---|---|
| M0 | Freeze this contract: `IoOperation`, `WriteContext`, crash states, guard set G1..G13, effect set E1..E11, `ProtectionReceipt`, `ReleaseDecision`, permit binding requirements (§3.9), capability fields, manifest logical schema, maintenance proposal, outbox payloads, error codes; decide OD-IO-01, OD-IO-02, OD-IO-04, OD-IO-05, OD-IO-07 and OD-IO-08, and OD-IO-06 with SEAM-14 OD-AUZ-07; confirm OD-IO-03, OD-IO-19, OD-IO-21 and OD-IO-22 (closed in this draft); pin commit/read hook semantics; select and prototype with CP-019 the conflict-guard mechanism and transaction bounds (proof is M1, MVP §6 L395); record the raw/transformed persistence boundary [ARCH] (MVP §21 L1570; §23 L1688; §4 L335) | Durable I/O measurements on dev XFS (labelled NVMe-oF, dev-only); single-member TiKV/PD transaction and conflict behaviour on Arm; DOCA AES-GCM, LZ4 decompression and EC encode/decode buffer feasibility on DOCA 3.5.0098 (D26; exact APIs qualified in M0, not assumed); development resource fit of storage+lb+TiKV/PD on one card with the card's resident kubelet/OVS/DMS/XLIO load (about 2 GB idle) accounted for | BF4 SKU feasibility and the BF4 combined stack (M0 requires both BF3 and BF4); DPU-owned flush boundary and local-disk access without host services, whose failure forces an architecture revision (MVP §21 L1582) (an operator-approved disposable XFS area on DPU-owned media could give a dev-only measurement; needs the operator's go); remote RDMA relay measurements |
| DEV-0 | Real raw path: PUT/GET/HEAD/DELETE, multipart, COPY with all transforms `none`, the SEAM-11 `local-dev` protection policy, inline and staged manifests, commit transaction, crash-state recovery and basic CP-017 abandoned-staging cleanup through CP-014/019/021/013/018/023 slices [ARCH] (PDE §7 L145; CPD §5 L194) | Yes: one card, local IPC between nv-stx-lb and nv-stx-storage, real XFS (dev-labelled) and on-card TiKV/PD; process-kill restart recovery | none to run the raw slice; a DPU-owned data disk before any durability claim |
| DEV-1 | Named failpoints, causal traces of W1..W7 and R1..R7, ambiguity reconciliation through the PDK, real S3 scenarios [ARCH] (PDE §6 L131; §5 L121) | Yes: failpoints, kill/restart at every phase, crash-after-persistence vs crash-after-commit | none |
| DEV-2 | CP-007 hooks at `put.admit`, inspection, `object.pre-publish`, `object.committed`; CP-008 derived output through `PublicationSink`; required-receipt aggregation [ARCH] (MVP §21 L1562; CPD §3 L135-L141) | Yes | none |
| DEV-3 | CP-009/010/011 at M1 scope with all eight combinations; reuse handshake; CP-016/CP-017 baseline planners with the plan/apply protocol; CP-005 backup pins; quarantine profile prototype only (its qualification is M2) [ARCH] (PDE §7 L148; CPD §6 L275; MVP §21 L1572; MKT §16 L730) | Eight combinations including a separate dev `nv-stx-kms` process; reuse/GC races; maintenance on one node (compaction, scrub, reclaim) | Repair/rebuild across nodes; EC placement |
| DEV-4 | Multi-card replicas on independent nodes, remote RDMA relay, LB member loss during PUT validation and multipart completion, rack-tag placement, node-loss rebuild; continues through M3 [ARCH] (MVP §21 L1564) | Not provable: one card is one failure domain; port loopback cannot stand in for independent nodes [ARCH] (MVP §3 L232) | ≥3 BF4 (or BF3 dev) nodes with real fabric; rack-tagged racks for rack tests |
| M1 | Replicated durable publication on 3–4 BF4 nodes; local and remote routing; crash recovery; multipart/COPY/DELETE; global lock enforcement at publication; all-eight-combination qualification; required pre-publication receipts; initial backup/restore through CP-005; CP-008 derived-output prototype [ARCH] (MVP §21 L1571; COV §2 L42, L45; CPD §6 L249; §3 L141) | Single-node BF3 development evidence only, reported as one failure domain and not as a qualified durability result while the data disk is host-exported | 3–4 BF4 nodes, HAProxy, 1+1 ingress |
| M2 | 4+2 EC with rack-aware placement; replication→EC conversion; direct cuObject paths; streaming/final gates; quarantine; all-required-validator aggregation; multipart/COPY/direct-path parity; advanced CP-016/CP-017; CP-008 qualification [ARCH] (MVP §21 L1572; §22 L1605; CPD §6 L250; §3 L141; MKT §16 L730) | EC arithmetic only (DOCA erasure-coding), not placement or durability | ≥6 independent nodes (8 recommended) across ≥3–4 racks, more when the selected EC/quorum policy needs them (MVP §3 L155; §11 L804); cuObject clients |
| M3 | 8–64 nodes, rolling upgrades, rack failures, sustained load and soak for this protocol [ARCH] (MVP §21 L1573) | none | Production-scale cluster |

## 10 Conformance tests

| ID | What | Level |
|---|---|---|
| CT-IO-01 | Write, multipart and maintenance state machines: property tests over `io-state-machines.v0.1.json`; no path from `Abandoned` to `Committed`; terminal exclusivity | unit |
| CT-IO-02 | Round-trip and unknown-required-field rejection for every IO schema and fixture version | golden-fixture |
| CT-IO-03 | Each guard G1..G13 failing alone yields its error and leaves no partial effect | unit (with SEAM-03 test double) and real-card |
| CT-IO-04 | Raw path: PUT/GET/HEAD/DELETE/multipart/COPY with all transforms absent and no KMS process; records persist explicit `none`; zero payload KMS calls | real-card |
| CT-IO-05 | Kill nv-stx-storage at every `io.w*` failpoint; after restart no partial object, abandoned staging reclaimed, committed versions readable | real-card |
| CT-IO-06 | Crash after commit before reply versus crash after persistence before commit; both verified through real S3 | real-card |
| CT-IO-07 | Ambiguous commit: drop the CP-019 commit response; `reconcile(commit_id)` returns the true outcome; commit/abandon exclusivity under a race | real-card |
| CT-IO-08 | Concurrent PUTs to one key and `If-None-Match: *` races: serialized, exactly one conditional success | real-card |
| CT-IO-09 | ACL revocation racing publication: no publication after the revocation commit | real-card |
| CT-IO-10 | Permit mismatch (length, digest, missing trailer signature, wrong execution generation): no publication, candidate abandoned | real-card |
| CT-IO-11 | Multipart: out-of-order and replaced parts, parts and completion through different nv-stx-lb processes, completion validates the ordered set, abort reclaims only unreferenced parts | real-card (functional), multi-card (statelessness claim) |
| CT-IO-12 | Multipart and object limit boundaries, including overflow attempts with checked arithmetic | unit |
| CT-IO-13 | COPY same-profile (reference reuse) and cross-profile (independent records, no envelope or dedup reuse); cross-namespace COPY rejected without disclosure | real-card |
| CT-IO-14 | All eight dedup × compression × encryption combinations with unselected packages physically absent, including multipart, range and COPY | real-card |
| CT-IO-15 | Compression enabled then `none`: incompatible dedup candidates produce fresh uncompressed records; old objects still read | real-card |
| CT-IO-16 | Selected provider removed: PUT and GET fail explicitly; no raw fallback | real-card |
| CT-IO-17 | Corrupted record copy in a disposable workspace: GET uses another copy or fails; bad bytes never released; scrub raises repair | real-card |
| CT-IO-18 | AEAD tag failure: no bytes released | real-card |
| CT-IO-19 | Small range of a large object reads only covering extents (storage I/O counters) | real-card |
| CT-IO-20 | Overwrite racing an in-flight GET: GET completes on the old generation; later head resolves the new one; null-version overwrites keep generations distinct | real-card |
| CT-IO-21 | DELETE in unversioned, enabled and suspended buckets; delete marker over a retained version; permanent deletion blocked by retention/legal hold; governance bypass per SEAM-06 | real-card |
| CT-IO-22 | DeleteObjects with 1,000 keys, some locked or retained: per-key results, no atomicity claim | real-card |
| CT-IO-23 | Hooks: `put.admit` deny before body; `object.validate` deny or crash blocks publication; `object.pre-publish` proposal rechecked; no plugin code inside the commit (trace check); `get.admit` deny blocks transfer authority | real-card |
| CT-IO-24 | Store-then-quarantine: committed `Pending`; ordinary GET, range, COPY source blocked; release only via validated receipt and authorized transition | real-card |
| CT-IO-25 | CP-008 derived output publishes through the same guards; source ACL revocation blocks the output | real-card |
| CT-IO-26 | Stale writer fence after lock break: publish rejected, new owner's buffers untouched | real-card |
| CT-IO-27 | Quota exhaustion mid-upload; reservation released on abort; no double spend through two ingress processes; crashes between reservation, commit and completion (ADMIN §8 L253) | real-card |
| CT-IO-28 | Reuse-pin versus GC retiring race via `io.reuse.after_pin_before_commit` and `io.gc.after_retiring_before_reclaim` | real-card |
| CT-IO-29 | GC/compaction concurrent with publication and a legal-hold change: nothing reachable or held is reclaimed | real-card |
| CT-IO-30 | Three replicas on three independent nodes; ack withheld until all three receipts; node loss pauses strict three-copy writes | multi-card |
| CT-IO-31 | Placement with missing, wrong and reused rack tags; insufficient domains → admission failure; never reported as fully protected | multi-card |
| CT-IO-32 | nv-stx-lb member loss (including the busiest member) during GET, PUT validation, multipart completion and direct RDMA: no duplicate publication, unsafe DMA reuse or namespace crossover; safe retry (MVP §18 L1310) | multi-card |
| CT-IO-33 | Remote RDMA relay versus local IPC: identical outcomes for the same scenarios | multi-card |
| CT-IO-34 | Node loss → CP-016 rebuild: verify before switch, old locations retired after readers drain, cancellation never drops the last copy | multi-card |
| CT-IO-35 | 4+2 EC: ack only after six fragments on six nodes; healthy reads fetch data fragments only; degraded reads; one-rack loss | multi-card (M2) |
| CT-IO-36 | Replication→EC conversion: replicas released only after the EC layout is published | multi-card (M2) |
| CT-IO-37 | Direct cuObject PUT/GET: worker-side validation, success only after all transfers, no DMA reuse before completion/fence | multi-card (M2) |
| CT-IO-38 | Power loss after acknowledgment on qualified DPU-owned storage with power-loss protection | multi-card (not on fsp01 NVMe-oF) |
| CT-IO-39 | Transform plan resolution: installation selects nothing; `Selection` never defaulted; unknown tags rejected | unit |
| CT-IO-40 | Zero bindings: no worker RPC on PUT/GET (counters) | real-card |
| CT-IO-41 | Trace explanation links scope, generations, reservation, hooks, persistence, receipts, publication, outbox and final response | real-card |
| CT-IO-42 | In-flight GET after ACL revocation terminates within the revalidation interval (OD-IO-06) | real-card |
| CT-IO-43 | Outbox payloads carry no object content and only the owning namespace's identifiers | golden-fixture |
| CT-IO-44 | Restart nv-stx-lb and nv-stx-storage independently during reads and staged writes; buffers retired safely; no early reuse | real-card |
| CT-IO-45 | Object size matrix: empty, 4 KiB, 64 KiB, 1 MiB, 64 MiB, multi-GiB, multipart boundaries and the protocol maximum; a maximum-size claim needs a real-device store and restore of unique data, since sparse tests prove arithmetic only (MVP §18 L1245, L1366) | real-card (up to dev-disk capacity), multi-card (maximum) |
| CT-IO-46 | Real multi-hook scenario runner: PUT through card S3, authorization, XFS/TiKV, streaming, validation, commit and GET, inspecting causal IDs and ordering (MKT §11 L583) | real-card |
| CT-IO-47 | Stream/multipart fuzzer: windows, offsets, retries, missing/duplicate/replaced parts and ranges against the real service (MKT §11 L584) | real-card |
| CT-IO-48 | Original bytes, S3 checksums, ETags, ranges, conditional requests, COPY, multipart assembly and retained versions stay correct through crashes and retries (MKT §17 L745) | real-card |
| CT-IO-49 | Section 4 extension contracts through local and remote test adapters: identical S3/multipart/range/lock/durability semantics, context propagation, `EncodedStore`/EC/repair without DEKs or S3 names, injected commit/read-hook failures yield no unauthorized acknowledgment or read bypass (MVP §18 L1325) | real-card, multi-card (remote adapter) |
| CT-IO-50 | Unrelated bucket packages disabled: standard DELETE/LIST/GET and safety mechanisms continue; CP-001..CP-004 and CP-007/CP-008 against multipart replacement/reordering, COPY, duplicate/out-of-order events and worker loss (MVP §18 L1329) | real-card |
| CT-IO-51 | Rack-local PUT preference: local selection when costs are comparable, bounded remote selection when it wins, full cross-rack durability before success, no extra local copies, no PUT preference for multipart (an upload's steps run on the server holding it, q182), unchanged permit and locking rules (MVP §18 L1312) | multi-card |
| CT-IO-52 | Fault injection between every write phase, power pull after acknowledgment, interrupted compaction/re-encoding, corrupt fragments, quorum partition, key revocation and interrupted backup (MVP §18 L1266) | real-card (phases, kills), multi-card (power, quorum) |
| CT-IO-53 | Enable a new required gate while an nv-stx-lb/storage cache holds the old policy generation: the request refreshes or is rejected, never bypasses the gate (MKT §16 L716) | real-card |
| CT-IO-54 | Quarantine disclosure: HEAD/LIST of pending/denied versions follow the declared rule (OD-IO-20); removing the scanner does not release them (MKT §7 L261) | real-card |
| CT-IO-55 | Conflict on a non-head guard key (quota, policy stripe) during an `If-None-Match: *` PUT: retried with full re-evaluation and committed when the condition still holds; 412 only when the head changed (INV-IO-52) | real-card |
| CT-IO-56 | Raw sub-record range read releases only bytes covered by a verified checksum; compressed/encrypted records are verified whole before slicing (OD-IO-21) | real-card |
| CT-IO-57 | Read audit A2 under a namespace policy that requires read audit: no GET/range response byte precedes the begin record's `AuditRef`; a stream killed after the first byte leaves a begin record reconciled as `interrupted`; at the SEAM-18 `recovery-floor` tier such reads are refused with `TEL_AUDIT_RESERVE_FULL` while unaudited reads continue (SEAM-18 §3.7, §3.9; OD-TEL-05) | real-card |
| CT-IO-58 | The §3.12 pipeline digest (INV-IO-53, 0.3). **Golden:** the §3.12 example selection gives the stated 67-byte input and digest, computed independently from the text (a Python `hashlib` byte string, recorded in the test). **PRESERVE:** two contexts that differ only in bucket ID, bucket name or bucket generation give one digest. **DENY:** a change of pipeline generation, either selection, the encryption summary or `record_format_version` each changes the digest. **Falsification:** dropping any one input turns its DENY red | unit |
| CT-IO-59 | (0.5) The PUT generation is adopted, never minted (INV-IO-54). **DENY:** one attempt whose token-bound generation already names a committed version at the key ends in `IO_GENERATION_EXISTS` on the first evaluation, with nothing published (refused at W1, nothing staged either); this is deterministic, never a retried `MD_CONFLICT`, `IO_PUBLISH_CONFLICT` or 412. A concurrent insert between W1's read and W6 ends the same way at E2, and the candidate is abandoned. **PRESERVE:** the committed `ObjectVersion` key's generation, `WriteContext.generation` and the `versionId` all derive from the `PutTarget.generation` the token binds, never from a storage-minted value; a version at the generation that carries the candidate's own `CommitId` is reconciled as its own commit (INV-IO-21), never refused. **Falsification:** a plain put with no W1 read, or the refusal treated as a retried `MD_CONFLICT`, turns the DENY red (M7); a W1 that mints its own generation for a PUT turns only the PRESERVE half red (M9). Lands with X5-b2 and D9-3 | unit (with the SEAM-03 test double) + real-card |
| CT-IO-61 | (0.6) No publication without its audit capture (INV-IO-48, §3.14 E11 rule). **DENY:** with the SEAM-03 test double's namespace outbox budget full, a PUT's W6 transaction is refused with `MD_OUTBOX_BACKPRESSURE`: no version, marker or E11 row is written, the candidate is not published, and the client gets no success and no `AuditRef`, only SEAM-03's `SlowDown`/503 mapping. **PRESERVE:** with room in the budget, the same PUT commits, and its E11 row is an `io.object.published` event whose `details` carry the commit's `CommitId`, generation, `versionId` and `VersionSeq`. **Falsification:** a W6 that writes the version and skips E11 when the budget is full turns the DENY red. Lands with X10b | unit (with the SEAM-03 test double) |
| CT-IO-62 | (0.6) Publication audit is required in every namespace (§3.14 E11 rule). For namespaces with each audit-policy shape the test double can express (no policy record, an explicit "off", an explicit "on"), every committed publication writes exactly one `audit.required` row, and the SEAM-08 `Completed` carries `AuditEvidence { required: true, persisted: <the T1 AuditRef> }`. **Falsification:** reading `required` from the namespace policy turns the "no policy" and "off" cases red. Lands with X10b | unit (with the SEAM-03 test double) |

## 11 Related seams

| Seam | Relationship | Shared types and rules |
|---|---|---|
| SEAM-01 workspace-crates (WS) | Places `nv-stx-object-io` and the kernel SEAM-05 modules in the DAG | Dependency direction (§3.3), `dev-failpoints` feature |
| SEAM-02 domain-model (DM) | Supplies identities and profiles; (0.5) a PUT's `InternalGenerationId` is issued by the nv-stx-lb kernel (SEAM-02 0.28 §3.2) and adopted at W1 | `InternalGenerationId`, `VersionSeq`, `CommitId`, `UploadId`, `ManifestId`, `RecordId`, `EcGroupId`, `RequestContext`, `BucketEncryptionProfileId`, `ByteRange`, `Selection<T>`, representation tag enum, `PipelineGeneration`, `ProviderProfileGeneration`, `BindingGeneration`, `PartGeneration`, `TopologyGeneration`, `BindingSetGeneration` (OD-IO-22), and the IO-requested `ProtectionReceiptId`, `PinId` and `ProposalId` kinds (§3.5) |
| SEAM-03 metadata-store (MD) | Stores every record IO writes; executes the commit | Head (`last_version_seq`), version (`version_seq`, `commit_id`, `manifest_root`, `binding_set_generation`), manifest page, multipart, RecordDirectory `0x22` (with RecordPin `0x23`; optional FingerprintIndex `0x21`, OD-MD-20), processing state including the version release row (ProcessingState `0x81`, zero binding, §3.6.7), outbox event classes (§3.6.6 registry, including `object.release-changed`, `object.tags-changed` and `upload.initiated`), `StagingLease` (crash-state evidence and inline manifests, OD-IO-03), `PublicationMarker` `0x16` with outcomes `Committed`/`Abandoned` (exclusion key, OD-IO-19 (a)), transaction and conflict API; `FreshnessProvider` hook placement (§3.8) |
| SEAM-04 persistence-format (PF) | Persists records; issues durability receipts | `EncodedStore`, representation tags, `DurabilityReceipt`, record header `staging_lease_id`, block check table (OD-IO-21), 32 KiB manifest page (OD-IO-08), `RecoveryReport`, flush rules; references IO's `ProtectionReceipt` |
| SEAM-06 locking-fencing (LK) | Supplies publish-time lock/fence/epoch checks and retention rules | G1, G4, G11; `FenceSet`, `WriterFenceRef`; `FreshnessProvider` (§3.16) and its positions; time policy for leases |
| SEAM-07 s3-api (S3) | Produces normalized operations; maps outcomes | ETag/checksum algorithms, versionId strings, error XML, conditional semantics, single-PUT limit |
| SEAM-08 lb-storage-rpc (RPC) | Carries operations, windows, permits, outcomes, replica writes, reconcile calls | `FinalValidationPermit` message, fields and authentication (§3.14; OD-RPC-17, OD-RPC-12 = OD-IO-04), permit wait (§3.18), capability envelopes, `ExecutionGeneration`, `RouteAttemptId`; (0.5) `PutTarget.generation`, required for a PUT (SEAM-08 0.10, INV-RPC-37) |
| SEAM-09 data-transport (TR) | Moves windows and records; owns buffer lifetimes | Typed buffers, window size, DMA completion and fencing; permit matcher (§3.10, OD-RPC-17) and `TR_PERMIT_MISMATCH` |
| SEAM-10 native-ffi (FFI) | DOCA EC, AES-GCM, LZ4 decode under CP-012/CP-011/CP-010 | Status codes, no false publication on native failure |
| SEAM-11 cluster-topology (TOP) | CP-013 proposals, worker scoring, placement generations, protection policies | `ProtectionPolicy`, `ProtectionPolicyRef`, `ProtectionScheme`, `DomainLevel`, `PolicyLabel` (§3.12), topology generation, node → server/rack inventory, placement validation inputs, hint invalidation events |
| SEAM-12 network-topology (NET) | Planes used by relay and replica traffic | none beyond plane choice |
| SEAM-13 service-identity (ID) | Identities of workers that may hold capabilities; permit and receipt authentication | Service instance IDs, MAC/key management |
| SEAM-14 authn-authz (AUZ) | Decisions and policy generations rechecked at G2; owns the scoped capability | `PolicyGeneration`, guard key sets; `ScopedCapability` header, `CapKind`, lifetime and verification (§3.15, OD-AUZ-05), revalidation interval (OD-AUZ-07 = OD-IO-06); IO supplies only `IoCapabilityFields` in `CapBody.io` (§3.22); (0.5) the nv-stx-lb kernel mints a PUT's generation at issuance and the PUT token binds it (SEAM-14 0.16 §3.15, INV-AUZ-64), which step 5 compares with `PutTarget.generation` |
| SEAM-15 key-provider (KEY) | DEK operations for selected encryption | No calls on `none` |
| SEAM-16 plugin-extension (EXT) | Hook descriptors, receipts, `JobCoordinator`, provider trait signatures, `OutputWriter` | Hook positions (§3.13), `ReleaseDecision`, `HookDispatcher` and `PublicationSink` in `nv-stx-extension-api` (OD-EXT-01 (a)) |
| SEAM-17 management-api (MGT) | Routes over IO state | Upload/commit status, dispositions, maintenance jobs, protection status |
| SEAM-18 telemetry-audit (TEL) | Spans per step, counters, audit capture | Span per step (`io.*` names in SEAM-18 §3.14) with attribute `phase` = `IoStep` (§3.8); E11 audit through `audit.required` (path T1); A2 read-audit begin/complete through `AuditAdmission` (path S1, §3.21 R3/R7, OD-TEL-05) |
| SEAM-19 deployment-runtime (DEP) | Configuration for IO defaults; storage-role drain | §3.30 defaults as config keys |
| SEAM-20 errors-retries (ERR) | Taxonomy and mapping | §6 codes in `schemas/errors/io.v1.toml` (§3.4): since 0.4 (SEAM-20 0.21) the fragment registers nine codes at their table-position ordinals, ordinal 7 reserved, and every other live row is held under SEAM-20 §3.6's held rule; §6 is the only copy of the IO classification; classification of `TR_PERMIT_MISMATCH` (§3.6); (0.5) the PUT-generation detection points (W1 read, E2 expected-absent write) raise the already registered `IO_GENERATION_EXISTS` (ordinal 20), and `IO_NOT_RELEASED` is registered at its held ordinal 23, so the fragment holds ten codes (SEAM-20 0.23 §3.6) |
| SEAM-21 admission-quotas (ADM) | Reservations and backpressure | `ReservationId`, G10, E8, `metering.evidence` reconciliation (§3.9.3) |
| SEAM-22 kms-service (KMS) | Server side of key operations | indirect only |
| SEAM-23 console-distribution (CON) | Distributes provider packages | none on the data path |
| SEAM-24 backup-recovery (BAK) | Consumes the outbox; kernel-held source pins and reclaim floor; restore publication | Backup pin row (§3.23 = SEAM-24 §3.12), `PublishRestore(RestorePublication)` promotion batches (SEAM-24 §3.15.1 step 2, identities preserved per OD-BAK-10), `PublishImport` (SEAM-24 §3.16), pre-ack gate |
| SEAM-25 billing-metering (BIL) | CP-023 (`nv-stx-provider@cp-023`) consumes `metering.evidence` | `metering.evidence` payload (§3.8), emitted by IO in the lifecycle transactions (§3.28), including part commit (OD-BIL-16) |
| SEAM-26 nvidia-platform (NVP) | Lifecycle drain/fence of storage roles | Planned-maintenance ordering, containment as failure |

## 12 Open decisions

| ID | Question | Options | Recommended default | Decide by |
|---|---|---|---|---|
| OD-IO-01 | Where do the guard set and commit-check live? | (a) `nv-stx-kernel::publication` with sequencing in `nv-stx-object-io`; (b) all in `nv-stx-object-io` | Interim (M0 freeze, 6 November 2026): (a): matches "kernel owns publication guards" (MVP §1 L12) while keeping orchestration out of the kernel | M0 crate freeze (SEAM-01) |
| OD-IO-02 | Is `CommitId` separate from `InternalGenerationId`, and are both allocated at W1? | (a) separate, both at W1; (b) generation doubles as commit identity; (c) generation assigned at commit | Interim (M0 freeze, 6 November 2026): (a): reconciliation needs an identity before commit, and ordering by `VersionSeq` removes the need for ordered generations. (0.5) For a PUT the generation is drawn in W1's nv-stx-lb half (the lb kernel at authorization, SEAM-14 §3.15) and the `CommitId` in its storage half; both still exist before commit, so (a) still holds | M0 with SEAM-02 |
| OD-IO-03 | Where are `Reserved`/`DataDurable` persisted, and may small objects publish the manifest inline? | (a) SEAM-03 `StagingLease` record for every write, with SEAM-04 records carrying `staging_lease_id` as `DataDurable` evidence; (b) SEAM-04 records carrying `staging_lease_id` as the only evidence for `Reserved`/`DataDurable` and for small inline manifests, with a TiKV staged record only for multipart and large manifests (the earlier draft placed this in a "CP-014 allocation journal", which SEAM-04 does not define) | Closed (cross-seam audit, 31 Oct 2026): (a). Every write has a SEAM-03 `StagingLease` record; inline manifests of up to 16 extents are stored in that record; `DataDurable` evidence is the SEAM-04 records carrying `staging_lease_id` plus the `StagingLease` record, because SEAM-04 defines no allocation journal and recovers by scanning segments keyed by the record header `staging_lease_id` (SEAM-04 §3.19). This satisfies the explicit crash states (MVP §9 L601) and keeps one recovery protocol with metadata GC and staged leases (MVP §6 L496); the exclusion key is the `PublicationMarker` key (§3.7). Transaction cost is measured in M0 (§8) | Confirm at M0 with SEAM-03/SEAM-04 |
| OD-IO-04 | Permit digest algorithm | SHA-256; CRC64; BLAKE3; reuse of a client full-object checksum | Closed (7 November 2026), closed at M0 by WP-M0-10 evidence: SHA-256 over the logical bytes in order, the recorded default, with the client's SHA-256 checksum reused when supplied; the same decision as SEAM-08 OD-RPC-12, which owns the permit `digest {alg, bytes}` field. The Arm SHA-2 instructions are present on the fsp01 BF3 B3220 (detected at run time by `aws-lc-rs` 1.18.2, with AES, PMULL and CRC; SHA-3 absent), and SHA-256 runs at 1.34 GB/s per A78AE core, 0.75 ns per byte (1 MiB median 784.6 µs; 4 KiB 1.31 GB/s), with its known answer passing on the card; nv-stx-lb and the worker each pay it on every permit-covered byte. Single-card development evidence (D24); the BF4 SKU's instruction set is release-gate evidence, NOT_AVAILABLE (D8), and another algorithm comes only as a new SEAM-08 feature bit. (1.x) Alg 2 CRC-32C was added as feature bit 18 for an unsigned PutObject only (XO operator directive, 7 November 2026, P2); SHA-256 stays the default and the only alg for every other target. | M0 with SEAM-08/SEAM-13 |
| OD-IO-05 | Mechanism of the G2 shared conflict guard in TiKV | pessimistic locks on head and policy-generation keys; guard-key writes; optimistic read-set validation if the pinned client supports it | Interim (M0 freeze, 6 November 2026): Pessimistic locks on the head key and the policy-generation keys in `policy_guard_keys` | Selected and prototyped in M0; proven in M1 CP-019 qualification (MVP §6 L395; CPD §4 L159) |
| OD-IO-06 | When do ACL changes affect in-flight transfers (MVP §13 L989 leaves it open)? Owned by SEAM-14 OD-AUZ-07, which supersedes the earlier 10 s default here | revalidate per window; per manifest page; time-based | Interim (M0 freeze, 6 November 2026): ≤ 5 s and at every manifest-page boundary and credit grant (SEAM-14 OD-AUZ-07; SEAM-09 OD-TR-14); on revocation stop issuing windows and terminate | M0 with SEAM-14 (OD-AUZ-07) and SEAM-09 |
| OD-IO-07 | Baseline record size without CP-009 | 256 KiB; 1 MiB; 4 MiB | Interim (M0 freeze, 6 November 2026): 1 MiB target, aligned with the 1 MiB dedup evaluation value (MVP §10 L633); maximum = SEAM-04 `max_record_payload` (default 4 MiB, ≤ 16 MiB per pool, SEAM-04 §3.22), so `record_target_bytes` never yields a record whose `stored_length` exceeds it | M0 measurement with SEAM-04 |
| OD-IO-08 | Manifest page bound and inline threshold | page bound 256 entries, ≤ 509 entries (SEAM-04 32 KiB page) or 4,096 entries; inline threshold 0, 16 or 64 extents | Interim (M0 freeze, 6 November 2026): ≤ 509 entries (SEAM-04 32 KiB page: 128 B header, 64 B entries, 4 B CRC, within the SEAM-03 32 KiB value bound; the earlier 1,024-extent default would need about 64 KiB); inline ≤ 16 extents | M0 with SEAM-03/SEAM-04 |
| OD-IO-09 | Copies under the SEAM-11 `local-dev` policy on one card | 1; 2 on distinct pools | 1 by default; 2 allowed on distinct pools, always labelled one failure domain | DEV-0 |
| OD-IO-10 | DeleteObjects execution | per-key transactions; bounded multi-key transactions | Per-key transactions, parallelism 16 | M1 |
| OD-IO-11 | Superseded generation retention in unversioned/suspended buckets | reclaim after pins drain + delay; keep until next GC cycle | After read pins drain and the reclamation delay | M1 with SEAM-07 |
| OD-IO-12 | Descriptor inheritance on COPY (MVP §13 L985 requires documentation) | inherit destination prefix chain; copy source descriptor | Inherit from the destination prefix chain; never copy the source descriptor implicitly | M1 with SEAM-14 |
| OD-IO-13 | Read-pin persistence (MVP §10 L748 names durable pins among the mechanisms protecting active reads; option (a) must show that the reclamation delay gives equivalent protection, or (b) applies) | node-local leases + reclamation delay; durable registration for every read | Node-local up to 15 min, durable registration beyond | M1 with SEAM-03 |
| OD-IO-14 | Commit-conflict retry count (all publications; G1..G13 re-evaluated on each attempt, INV-IO-52) | 0..N retries | 3 retries, then `IO_PUBLISH_CONFLICT` | M1 |
| OD-IO-15 | Staging lease, heartbeat and abandonment timing given unsynchronised clocks | wall-clock leases; lease generations with quorum time | Interim (M0 freeze, 6 November 2026): Lease generations fenced by CAS; durations 300 s / 30 s; time from SEAM-06 | M0 with SEAM-06 |
| OD-IO-16 | Whole-object `get.inspect` gates | prior receipt only; full staging allowed | Prior valid receipt by default; full staging only with an explicit binding budget | M2 with SEAM-16 |
| OD-IO-17 | Metadata-only COPY when the destination protection policy differs | reuse + re-protect; always fresh records | Reuse only if existing protection satisfies the destination policy; otherwise fresh records | M1 |
| OD-IO-18 | Audit capture for publication | in-transaction outbox event as audit source; separate protected spool ordered by `VersionSeq` | **Closed (1 November 2026, WP-M0-18 task 8, Gate A, with SEAM-18): the recommended default.** The `audit.required` outbox event written inside the publication commit (E11; SEAM-18 path T1) is the publication's audit source, so the mutation and its audit commit or fail together. The separate protected spool ordered by `VersionSeq` is not adopted. Export is SEAM-18's: R1 sealing by the mandatory outbox consumer `audit-sealer`, then R2 independent copies (SEAM-18 §3.7-§3.9). The recorded default: outbox event in the commit is the audit source; SEAM-18 decides export | M0 with SEAM-18 |
| OD-IO-19 | Exclusion key outcome: the earlier SEAM-03 draft's `PublicationMarker` had only outcome `Committed` and treated presence as proof of commit | (a) add outcome `Abandoned` to the marker and read the outcome field; (b) a separate abandonment family that the commit transaction reads and guards; (c) the earlier draft's invisible marker in the object-version family | Closed (cross-seam audit, 31 Oct 2026): (a). SEAM-03 §3.6.2 adds `outcome: Committed \| Abandoned` to `PublicationMarker` `0x16`; `Abandoned` is written only by CAS on absence and absence is never read as commit (SEAM-03 INV-MD-60, CT-MD-12); one key gives conflict-detected exclusivity without polluting version listings, and recovery runs by commit ID and version state (MVP §9 L597, L601) | Confirm at M0 with SEAM-03 |
| OD-IO-20 | HEAD/LIST disclosure of pending/denied (quarantined) versions (MKT §7 L261 requires a specification) | (a) listed normally, HEAD returns metadata plus a release-state extension header, GET/COPY/range denied; (b) listed only to principals with the inspection grant | (a): silent omission is prohibited by MKT §7 L261; (b) only as an explicit owner-selected policy | M2 with SEAM-07/SEAM-16 |
| OD-IO-21 | Integrity granularity for sub-record range reads | (a) whole-record verification before any release; (b) per-block checksums in SEAM-04 framing for raw records | Closed (cross-seam audit, 31 Oct 2026): (b) for raw records, using the SEAM-04 §3.8 per-block CRC32C check blocks (CT-PF-18/19); whole-record verification for compressed or encrypted records | Confirm at M0 with SEAM-04 |
| OD-IO-22 | Type of the bucket hook-plan generation (`WriteContext.binding_set_generation`, `RequiredReceiptSet.binding_set_generation`, formerly `pipeline_generation`): SEAM-02 defines `BindingGeneration` per binding and `PipelineGeneration` for the transform pipeline | (a) new per-bucket generation in SEAM-02; (b) a vector of `(binding_id, BindingGeneration)`; (c) reuse `PipelineGeneration` for both plans | Closed (cross-seam audit, 31 Oct 2026): (a), named `BindingSetGeneration` (the name SEAM-03 `ObjectVersion.binding_set_generation` already uses); one value recorded in the release decision as MKT §6 L226 requires; SEAM-02 adds the type | Confirm at M0 with SEAM-02/SEAM-16 |
| OD-IO-23 | Which data is "suitable" for 4+2 EC (MVP §11 L772 names larger immutable chunks or sealed groups) | per-record size threshold; sealed segment groups only; per-bucket policy choice | Sealed segment groups (no further appends) whose data fragments are each at least one record target (OD-IO-07); everything else stays replicated; converted through MT1..MT8 | M2 with SEAM-04/SEAM-11 |

**Owed: per-namespace publication audit** (0.6; X10 rulings, 5 November 2026). Until it is decided, §3.14's E11 rule
holds: publication audit is required in every namespace. A per-namespace rule, if one is wanted, must be decided
before any switch that disables mutation audit exists (an owner for the namespace audit policy that SEAM-18
OD-TEL-05 refers to). It must then meet
four conditions (SEAM-03 co-owner nv-stx5, 5 November 2026):
1. **Guard G2 covers it only with a real record.** It holds only after SEAM-03 OD-MD-36 gives the policy its real
   record, and only if a change to the rule bumps `policy_generation` in the same transaction. The stand-in view is
   static, so it guards nothing.
2. **Fail closed at both layers.** The SEAM-03 view and this seam's decision both read an unknown or absent value as
   `required = true`. DENY tests cover a wire value of 0 and an absent stand-in field.
3. **The view's bytes.** The field goes into `NamespaceAuthorityView` field 10, either as an additive v1 field or
   with a view version bump, together with the decoder rule for a reader that predates it.
4. **Bound to the snapshot.** The plan states how `required` travels bound to the `PolicyGuardSet` snapshot that W6
   re-checks, so the decision and the guard read the same generation.

SEAM-18 §3.6 (the `io.object.published` row) records the same item from its side.

## 13 Change protocol

A change to this seam updates, in the same change set (router skill `nv-stx-seams`; guarding skill
`.claude/skills/nv-stx-seam-object-io-protocol/SKILL.md`):

1. This document: bump `Version`, add a Changelog line, keep IDs append-only (retired IDs marked "Retired").
2. `crates/nv-stx-object-io/src/lib.rs` `SEAM_VERSION`, and the affected modules.
3. `crates/nv-stx-kernel/src/publication.rs`, `crates/nv-stx-kernel/src/protection/pins.rs` and
   `crates/nv-stx-kernel/src/authority/capability.rs` for guard, pin or capability changes.
4. The IO schemas listed in the header and their fixtures in `schemas/records/fixtures/io/`.
5. `schemas/errors/io.v1.toml` and the SEAM-20 mapping for any new or changed code.
6. Every `// SEAM-05 INV-IO-NN` enforcement comment affected by an invariant change.
7. Real-card scenarios under `tests/scenarios/` that cover the changed CT-IO items, rerun with their
   consumers (CP-007/CP-008 and the S3, metadata, protection conformance suites) [ARCH] (MVP §18 L1270).
8. Neighbour documents when a shared type moves: SEAM-02 (generation types, `BindingSetGeneration`
   (OD-IO-22), the `ProtectionReceiptId`/`PinId`/`ProposalId` kinds), SEAM-03 (record families,
   `StagingLease`, `PublicationMarker` outcomes (OD-IO-19), the version release row, outbox event classes in
   the §3.6.6 registry), SEAM-04 (receipt fields, references to IO's `ProtectionReceipt`), SEAM-06
   (publish checks, `FenceSet`, `FreshnessProvider` positions), SEAM-07 (outcome mapping), SEAM-08 (permit
   binding requirements, capability, reconcile messages), SEAM-09 (permit matcher), SEAM-11 (protection
   policy types), SEAM-14 (capability kinds and `CapBody.io`, revalidation interval), SEAM-16 (hook positions,
   `HookDispatcher`, `PublicationSink`), SEAM-18 (`IoStep`, A2 read audit), SEAM-21 (reservation
   transitions), SEAM-24 (backup pin row, `RestorePublication`), SEAM-25 (`metering.evidence` transitions).
9. The architecture plans are not edited by seam changes; a conflict with an [ARCH] item goes to an
   architecture change first [ARCH] (MVP §4 L349).

## 14 Source trace

| Requirement / statement | Citation |
|---|---|
| Kernel owns publication coordination, protection guards, fencing, buffer lifetimes | MVP §1 L12; §20 L1435-L1438; MKT §1 L35; CPD §2 L79 |
| Transforms optional; empty pipeline valid; never mandatory kernel transformation | MVP §1 L24; §10 L617; CPD §1 L47, L55 |
| LB holds no durable object/multipart/lock state | MVP §1 L34; §3 L236; §12 L854 |
| Rack-local ingest never changes durable placement | MVP §1 L38; §12 L848, L914 |
| Never remove durability or authorization for a benchmark | MVP §1 L47 |
| Storage service: kernel plus providers through scoped operations | MVP §3 L163, L177 |
| Storage role drained before removal | MVP §3 L218 |
| Single-node dev: same contracts, no fabricated replicas | MVP §3 L232 |
| Local and remote execution share one contract | MVP §4 L288; §12 L938 |
| One engine; confidential extends, not forks | MVP §4 L318; CONF §1 L21 |
| `TransformProvider` baseline and next phase | MVP §4 L323; §20 L1495 |
| Trusted context, unknown profile rejection | MVP §4 L333 |
| Logical execution separated from persistence; selected-transform-then-protection | MVP §4 L335 |
| Versioned formats; explicit `none`; manifests authenticate mapping | MVP §4 L339 |
| `FreshnessProvider` before-commit/ack hooks; no second commit protocol | MVP §4 L341 |
| Kernel retains namespace ownership, allocation capabilities, generation checks | MVP §5 L353 |
| Independent nodes first; two mounts on one server not independent | MVP §5 L363 |
| NVMe write-back tier ack rule | MVP §5 L365 |
| Record fields; raw records no DEK; no cross-namespace sharing; paged manifests | MVP §5 L375 |
| Direct I/O not a barrier; fsync/flush before persistence; torn tails | MVP §5 L377 |
| Kernel coordinates transitions through CP-019 | MVP §6 L383; CPD §4 L159 |
| Restore one namespace by fenced logical publication | MVP §6 L434; §14 L1011 |
| Relocation uses verified copy, generations, fencing | MVP §6 L442 |
| COPY inside one namespace | MVP §6 L450; §7 L528 |
| Reserve quota before work | MVP §6 L458; ADMIN §6 L214 |
| Key layout: head, version, manifest page, multipart, record directory and optional fingerprint index, outbox | MVP §6 L468-L486 |
| Fresh generation per publication; pinned reads; superseded retention | MVP §6 L494 |
| Small commit transaction; incremental staging; one recovery protocol | MVP §6 L496 |
| Shared conflict guard for authorization and conditional writes | MVP §6 L498 |
| Visibility after commit; quorum loss stops mutations | MVP §6 L500 |
| Kernel-owned authorization, operation identity, guards, durability ack | MVP §7 L504 |
| Object and multipart operation sets | MVP §7 L510-L511 |
| DeleteObjects 1,000 keys, not atomic, per-object results | MVP §7 L522; CPD §2 L79 |
| Metadata-only COPY reuse conditions; separate source/destination authz | MVP §7 L528 |
| Core operations without bucket bindings | MVP §7 L530 |
| Retained version protected under new version/delete marker | MVP §7 L548 |
| Retention applied atomically; destructive paths check protection | MVP §7 L550 |
| Lock re-requirement at publication; stale owners cannot publish | MVP §7 L568-L570 |
| Multipart limits; checked arithmetic | MVP §8 L578, L582 |
| Write protocol steps 1-6, multipart, crash states | MVP §9 L590-L601 |
| Read protocol, ordinary GET, EC read, relay, capabilities | MVP §9 L605-L613 |
| Fixed transform order; all-absent path | MVP §10 L624-L631 |
| Dedup scope and compatibility | MVP §10 L633; MKT §1 L50; CPD §4 L149 |
| Compression incompressible `none` | MVP §10 L635 |
| Fresh DEK per record; AES-GCM nonce rules; manifest authentication | MVP §10 L637-L639 |
| New bucket and copy for encryption changes | MVP §10 L643, L655-L657 |
| CP-017 proposals; kernel rechecks; abandoned staging without lifecycle | MVP §10 L746 |
| Reachability roots, pins, reclamation delay | MVP §10 L748 |
| Reuse pin versus GC handshake | MVP §10 L750 |
| Compaction ordering | MVP §10 L752 |
| Kernel enforces protection; no weaker fallback | MVP §11 L756 |
| Profiles by node count | MVP §11 L762-L766 |
| EC ack after six fragments; admission failure on insufficient domains | MVP §11 L770 |
| Default replicas; conversion ordering; no full re-encode on join | MVP §11 L772 |
| EC domain-loss test from current placement | MVP §11 L795 |
| No silent same-rack fallback; placement generation with receipts | MVP §11 L808-L810 |
| Scrub and repair priorities | MVP §11 L812 |
| Multipart via different LB members | MVP §12 L830 |
| Stateless LB members; ambiguous-commit rules preserved | MVP §12 L854 |
| Workers revalidate capabilities | MVP §12 L874 |
| Routing reuses manifest lookup; hint invalidation via outbox | MVP §12 L884-L886 |
| Compute offload ships encoded records | MVP §12 L900-L902 |
| PUT cost to durable success; ingestion vs durability placement; multipart per part | MVP §12 L906-L916 |
| cuObject success after all transfers | MVP §12 L926 |
| Invalid stream abandoned; final-validation permit | MVP §12 L952-L954 |
| Operation routing rules; stale location; no splice after bytes | MVP §12 L964-L971 |
| Descriptor inheritance documented; in-flight revalidation open | MVP §13 L985, L989 |
| Outbox per namespace; backup pins; sync remote-commit profile | MVP §14 L1005-L1013 |
| PUT telemetry fields; fan-out counting; batched counters | MVP §16 L1103, L1131, L1137 |
| Console outside durability path | MVP §16 L1169 |
| Rebuild ordering and verification | MVP §17 L1199-L1206 |
| Pipelining, chunk size independence, small ranges | MVP §18 L1231-L1232 |
| 80% narrowest-stage target | MVP §18 L1239 |
| Correctness acceptance and fault injection | MVP §18 L1266 |
| Scenario evidence (cross-namespace, stale owner, repair, routing, RDMA, LB loss, rack PUT, combined roles, extension contracts, packages, ABI, copy, eight combos) | MVP §18 L1300-L1342 |
| Provider receipts bound but not proof; required provider failure | MVP §20 L1440, L1448 |
| Extraction table (CP-021, CP-009..011, CP-012/015, CP-013, CP-016/017) | MVP §20 L1466-L1474 |
| Contract families (`ObjectReader`, `TransformProvider`, `EncodedStore`, `PlacementPolicy`) | MVP §20 L1494-L1497 |
| Hook catalogue; all required validators | MVP §20 L1507-L1509 |
| Named failpoints | MVP §20 L1536 |
| Cache ack not durability | MVP §20 L1550; FPC §5 L94 |
| Stage gates M0-M3, DEV-0..DEV-4 | MVP §21 L1560-L1584; PDE §7 L139-L151; CPD §5 L194-L200, §6 L249-L250 |
| Hook positions and semantics | MKT §6 L192-L211 |
| PUT and GET sequences | MKT §6 L228-L247 |
| Publication profiles; quarantine | MKT §7 L255-L263 |
| `finish_output` stages a proposal | MKT §9 L405-L412 |
| No callbacks inside commit; broker checks before submission | MKT §9 L432, L440 |
| Cross-profile COPY | MKT §9 L483-L485; MVP §9 L590 |
| Empty plan cost | MKT §12 L600 |
| Receipts, management routes | ADMIN §9.2 L287; §9.3 L297-L299; COV §2 L42, L45, L49 |
| Metering outside commit | ADMIN §7 L233, L239 |
| Trusted provider receipts limits | CPD §2 L79; §4 L154 |
| Lifecycle rechecks; abandoned staging without binding | CPD §3 L117 |
| Real failure scenarios; trace explanation; restart ambiguity | PDE §5 L115, L121; §6 L131 |
| Confidential reuse of protocol | CONF §1 L17-L21; §1.1 L35; §1.3 L64-L76; §1.4 L80; §5.2 L187-L200; §14 L539, L557, L607 |
| Confidential freshness, trust-class import, record limits | CONF §2 L94; §8 L332-L337; §12 L436; §15.3 L633-L635 |
| DOCA compression and buffer-only EC/AES-GCM | MVP §2 L70-L72 |
| Proposals and scoped object operations; more racks for real policies | MVP §3 L103, L155 |
| Protocol-limit errors | MVP §8 L584 |
| Restore protective hold, fencing epoch, no timer restart | MVP §6 L466; §7 L556; §14 L1013 |
| Telemetry assignments, compute-only racks, top-of-rack locality | MVP §12 L824-L826, L844 |
| Delivery paths | MVP §12 L947-L948 |
| Placement aggregates from committed events | MVP §16 L1123 |
| Buffer pools; LB failover; rack-local PUT test; live metrics | MVP §18 L1229, L1308-L1313 |
| Size matrix; maximum-size validation | MVP §18 L1245, L1366 |
| Replacement media; resume fenced jobs | MVP §17 L1199, L1203 |
| MVP framing and stage gates | MVP §1 L42; §21 L1566, L1584; §22 L1605, L1635, L1661; §23 L1688 |
| Execution paths; pipeline plan resolution | MKT §1 L39-L41; §6 L192 |
| Evidence states; quarantine disclosure | MKT §7 L259-L261 |
| Process death is not DMA completion | MKT §5 L188; §12 L612 |
| Async processors, released versions, DAG, job loss | MKT §9 L376, L399; §10 L501; §12 L601-L602, L622 |
| Stale cache gate; license expiry; P3 | MKT §13 L669; §16 L716, L730 |
| Scenario runner, fuzzer, acceptance 5 and 19 | MKT §11 L583-L584; §17 L745, L759 |
| Coverage rows | COV §2 L42-L49; §4 L103-L125; §5 L131; §6 L173; §8 L207; §10 L240 |
| Framework prerequisites; backup barriers; algorithm placement | CPD §2 L72; §3 L123; §5 L218; §7 L296 |
| Development stack is real product behaviour | PDE §2 L35; §3 L64; §7 L151 |
| Configuration and warning-only changes | PCFG §1 L17; §4 L93-L97; §5 L111; §7 L212; DIST §5 L140 |
| Admin routes, scopes, keys, quota races | ADMIN §4 L147-L151; §5 L176-L180; §6 L208-L214; §8 L253; §9.4 L316 |
| Policy advice outside transactions | NVI §3 L129 |
| Future packages: optional services, index fencing, caches, checkpoints, preparation | FPC §2 L42; §4.1 L66; §5 L86-L94; FUTURE-AI-DATA-CENTER-PLAN §4 L60; FUTURE-FEATURES FF-004 L78, FF-005 L84; AI-DATA-FACTORY-FEATURE-GAPS §3.4 L91 |
| Plan-check record: `EncodedStore` rename, durable writes precede publication, greenfield contracts, multipart limits | CHECK §Preamble L11; §Reviewed Areas L101; §Local Anchor Table L146; §External Anchor Table L221 |
| Platform maintenance ordering and containment | NVI §4 L146 |
| Configuration generation pinning | PCFG §4 L93; §5 L111 |
| CP-023 runs as a separate provider process reached by bounded typed dispatch, outside the host's failure boundary | CPD §1 L45; ADMIN §1.1 L44 |
| Metering from authoritative lifecycle/outbox events | MVP §15 L1067; ADMIN §7 L233, L239 |
| Processing release state lives in the processing-state family, not the version record | MVP §6 L474, L484 |
| Kernel owns source pins and accepted checkpoint state; CP-005 constructs barrier evidence | MVP §14 L997 |
| Successful and failed access recorded according to policy (A2 read audit) | MVP §16 L1091 |
| Restore retains ownership and retention state; new access/fencing generation | MVP §6 L466 |
| A PUT's generation is minted by the nv-stx-lb kernel at authorization, bound by the PUT token and adopted at W1; a duplicate committed generation is refused; abandoned-attempt uniqueness rests on the lb CSPRNG and the token (§3.2, §3.5, §3.8, §3.16, INV-IO-54, CT-IO-59, `IO_GENERATION_EXISTS`) | XO ruling X7 (a), 4 November 2026, and XO rulings of 4 November 2026 on `IO_GENERATION_EXISTS` and "exists"; MVP §6 L494 |
| Publication audit: E11 is `io.object.published`, required in every namespace; a full namespace outbox refuses the publication (`MD_OUTBOX_BACKPRESSURE`); the per-namespace rule is owed with four conditions (§3.14, §3.28, §12, INV-IO-48, CT-IO-61, CT-IO-62) | MVP §20 L1438; MVP §12 L854; SEAM-03 INV-MD-32; X10 rulings of 5 November 2026 (nv-stx; nv-stx5's conditions) |

## Changelog

<!-- nv-stx:seam-changelog begin (generated: add a fragment under PLANS/architecture/seams/changelog/SEAM-05/, then the train's stamp PR runs `cargo xtask seam-stamp`; never edit this block) -->
| Version | Date | Change |
|---|---|---|
| 0.1 | 31 October 2026 | Initial draft; adversarial verification pass on the same day: citation fixes (MVP §10 L619, TiKV qualification stage, restore sources, DeleteObjects, PartAttempt), exclusion key moved to the SEAM-03 `PublicationMarker`, conflict retry no longer reported as 412, sub-record range-read verification, evidence states, maintenance steps renamed MT1..MT8, coverage additions (§3.31, INV-IO-49..52, CT-IO-45..56, OD-IO-19..22) |
| 0.1 | 31 October 2026 | Cross-seam audit fixes: `FreshnessProvider` positions aligned with SEAM-06 §3.16/SEAM-03 §3.8 (before_commit inside the open transaction, authorize_read before R3); `WriteContext.fence: FenceSet` (SEAM-06 §3.4) replaces `namespace_epoch`/`writer_fence`, also in the capability table and the publish sketch; SEAM-02 identity names (`VersionSeq` replaces `CommitSeq`, `InternalGenerationId`, `BindingSetGeneration` closing OD-IO-22 (a), `BucketEncryptionProfileId`, SEAM-02 `ByteRange` and `Selection<T>`, requested `ProtectionReceiptId`/`PinId`/`ProposalId` kinds); outbox events renamed to SEAM-03 classes, with `routing.invalidate`, `object.release-changed`, `metering.evidence` and `audit.required`; `FinalValidationPermit` struct removed (message SEAM-08 §3.14, matcher SEAM-09 §3.10), no wall-clock permit expiry, `IO_PERMIT_MISMATCH` retired for `TR_PERMIT_MISMATCH`; SEAM-11 protection policy types replace IO's; `ProtectionReceipt` gains `subject` and `topology_generation` and becomes the single definition; durability-receipt table matched to SEAM-04; allocation journal replaced by `StagingLease` + `staging_lease_id` (OD-IO-03 (a)); manifest page bound ≤ 509 entries with a byte-home table; OD-IO-21 closed (b) for raw records; `HookDispatcher`/`PublicationSink` in `nv-stx-extension-api` (OD-EXT-01 (a)); kernel module paths per SEAM-01 §3.5; error fragment `schemas/errors/io.v1.toml`; CP-023 as a separate provider process |
| 0.1 | 31 October 2026 | Cross-seam reconciliation: §6 error table takes SEAM-20 §3.6 kinds and `RetryClass` names and §3.20 renderings (`IO_DECODER_UNAVAILABLE` and provider codes 503 per OD-ERR-05, `IO_CAPABILITY_INVALID` internal refresh then 503, `IO_PUBLISH_CONFLICT` 503 `SlowDown`, `IO_NOT_RELEASED` `InvalidObjectState`; `IO_PROTECTION_INVALID` and `IO_REUSE_LOST` rows added for G8/G9); release state moved from E2 to E5 (version release row, ProcessingState `0x81`, SEAM-03 §3.6.7; MVP §6 L484) and `CommitId` in E2 tagged [PROPOSED]; outbox: `object.release-changed` recorded as registered, tag mutations emit `object.tags-changed`, `upload.initiated` added, `metering.evidence` at UploadPart/UploadPartCopy part commit (SEAM-25 OD-BIL-16); "chunk directory" renamed RecordDirectory `0x22` (FingerprintIndex `0x21` optional); `IoStep` enum (W1..W7, R1..R7) for SEAM-18 `io.*` spans; A2 read audit at R3/R7 (SEAM-18 §3.7, OD-TEL-05) with CT-IO-57; §3.22 capabilities reduced to the SEAM-14 `CapBody.io` payload `IoCapabilityFields` with `CapKind::ObjectRead`/`ReplicaWrite` (`ReadCapability` and the replica-write capability names retired), holder-relative lifetime (SEAM-14 OD-AUZ-05), revalidation ≤ 5 s (OD-IO-06 now owned by SEAM-14 OD-AUZ-07, decided at M0); OD-IO-07 maximum = SEAM-04 `max_record_payload` (was 8 MiB); OD-IO-19 closed (a) per SEAM-03 §3.6.2; CP-005 party row and backup pin row: the kernel holds source pins via the SEAM-24 §3.12 reclaim floor; restore publication preserves `InternalGenerationId`/`PublicVersionId` (SEAM-24 OD-BAK-10), `RestorePublication` defined as the SEAM-24 promotion batch, import gets new generations, INV-IO-03 restore clause; console and verifier names marked [PROPOSED] decision, named by product owner 31 Oct 2026 |
| 0.1 | 31 October 2026 | Operator decisions D1-D23 recorded; §14 source trace row for MVP §6 L468-L486 now reads "record directory and optional fingerprint index" instead of "chunk directory", matching MVP §6 L477 as amended by operator decision, 31 October 2026 (D15), which closes SEAM-03 OD-MD-20 and SEAM-04 OD-PF-19 at option (a). Wording only: no contract, ID, guard or effect changes (E9 and §11 already name RecordDirectory `0x22` with the optional FingerprintIndex `0x21`), no OD-IO row changes, no M0 §11 recommendation routed to this seam; version stays 0.1 (pre-freeze draft) |
| 0.1 | 1 November 2026 | D25-D29 sweep (lane nv-stx, doc owner): §9 fsp01 facts follow D26 (DOCA 3.5.0098) and run control follows D25 (`card-guard` heartbeat, throttle-signal pull-back, no run cap); version unchanged (editorial, no contract change) |
| 0.2 | 1 November 2026 | Gate A pass, WP-M0-18 task 8 (lane nv-stx5, with lane nv-stx as document owner, and SEAM-18 0.4). OD-IO-18 closed at its recommended default: the in-commit `audit.required` outbox event (E11, SEAM-18 path T1) is the publication's audit source; the separate `VersionSeq`-ordered spool is not adopted; export is SEAM-18's (R1 `audit-sealer`, R2 copies). §12 row and the E11 tag updated; `SEAM_VERSION` 0.2. No new INV, CT or OD; no behaviour change and no [ARCH] statement changed |
| 0.3 | 3 November 2026 | Pipeline digest and permit verdict (lane nv-stx, owner; D36 WP-D0-13 X5-b2, the first real PUT). **Why:** SEAM-03 §3.6.2 requires `representation.pipeline_digest` (SHA-256, 32 bytes) on every ObjectVersion, but no seam defined its input, and the only writer (CP-019's `tikv-pd-fit` scenario) wrote a constant. SEAM-08 0.6 rule 14 (a) (#507) needs a home for the verified-permit verdict. **Change (§3.12):** the pipeline digest is defined (label, pipeline generation, both selections, the encryption summary and the record format version, in SEAM-02 DM-CBE), with a golden example. `PermitVerdict` gets its logical content and byte home: the StagingLease body, plus the skeleton's interim rule that a crash before commit abandons the candidate. New INV-IO-53 and CT-IO-58. Code: `nv_stx_object_io::pipeline::digest`; object-io gains the aws-lc-rs edge (SEAM-01 INV-WS-10, the one crypto API), which the engine's running SHA-256 for permit matching also uses. `SEAM_VERSION` 0.3. No OD changed and no [ARCH] statement changed |
| 0.4 | 4 November 2026 | IO-REG, the IO error fragment (lane nv-stx, owner of SEAM-05, SEAM-20 and SEAM-03; XO ruling of 4 November 2026: IO-REG ships before X7 and X5-b2; with SEAM-20 0.21 and SEAM-03 0.23; [PROPOSED]). **Why:** no IO code was registered, so X5-b2 and D9-3/D9-4 could not raise one and a DEV-0 runner negative could not expect one. **§6:** the table gets separate `Kind` and `Retry` columns and a `Registered` column. Its rows are in ordinal order: the two combined rows are split in written order (`IO_PROVIDER_MISSING`, `IO_PROVIDER_FAILED`; the three `IO_VALIDATION_*`), and Retry lists the default first, then the other allowed class. The new row `IO_GENERATION_EXISTS` sits at position 20, with Kind `internal` and Retry `no`, because a reused generation is not retryable. "Exists" means committed, and reuse of an abandoned attempt's generation is SEAM-03 OD-MD-34. The preamble says the table is the single copy of the IO classification (SEAM-20 0.21 removes its duplicate) and that every row's effect is its kind's §3.3 default, with `IO_COMMIT_AMBIGUOUS` carrying the `ReconcileRef::Commit` variant (tested at its first raise site, D9-3/D9-4). It also fixes the ordinal rule: position = ordinal, 0.4 fixes the order, new codes are appended, and no row is deleted, renamed or moved. **Registration:** `schemas/errors/io.v1.toml` registers the nine codes raised from X5-b2 and D9-3/D9-4 (ordinals 1, 8, 9, 19, 20, 21, 22, 24, 26); ordinal 7 (`IO_PERMIT_MISMATCH`, retired) is reserved; the other live rows are held. The golden fixture `schemas/errors/fixtures/io/codes.v1.json` pins all 30 positions. §11 SEAM-20 row updated. `SEAM_VERSION` 0.4. No INV, CT or OD of this seam changed, and no [ARCH] statement changed |
| 0.5 | 4 November 2026 | X7, the PUT generation contract (lane nv-stx, owner; XO ruling X7 (a) with conditions, and the XO rulings of 4 November 2026 on `IO_GENERATION_EXISTS` and on "exists"; plan `PLANS/implementation/notes/D36-X7-put-generation-contract-plan.md`; one contract PR with SEAM-08 0.10, SEAM-14 0.16 and SEAM-02 0.28). Drafted as 0.4; renumbered 0.5 on rebase onto IO-REG's 0.4 (#601), which already registers `IO_GENERATION_EXISTS` (ordinal 20, `internal`, `no`) and records the abandoned-attempt question as SEAM-03 OD-MD-34. X7's §6 meaning text is folded into that row (its Kind, Retry and Registered columns stand), and every "SEAM-03 OD to be recorded" pointer now names OD-MD-34. **Why:** a single-shot PUT `Dispatch` carries one `ObjectStage` token whose binding holds a generation, and the holder compares it at SEAM-14 step 5. But §3.5 had storage assign the generation at W1, and SEAM-08 `PutTarget` could not carry one, so no PUT could pass step 5. **Change:** the nv-stx-lb kernel mints a PUT's generation at authorization, and the PUT token binds it. `PutTarget.generation` carries it, and the storage kernel adopts it at W1 and never mints one for a PUT. Every other publication is unchanged. Edits: §3.2 admission row, §3.5, the §3.6 comment, the §3.7 edge, the §3.8 W1 row and sequence, E2 written expected-absent (a commit-time precondition with its own code, not numbered G14; the attempt's own commit goes to the reconcile first; no SEAM-08 negotiation, because no release has published a PUT), a §3.16 row, new INV-IO-54 and CT-IO-59, the §6 row `IO_GENERATION_EXISTS`, and §11 rows (SEAM-02, -08, -14, -20). OD-IO-02 stays open at (a), with a note. The §6 row carries "exists means committed" and the residual risk: an abandoned attempt rests on the lb's ≥ 128-bit aws-lc-rs CSPRNG and the token; storage-side detection is SEAM-03 OD-MD-34. `IO_GENERATION_EXISTS` is registered (0.4, ordinal 20); no code raises it before X5-b2. The W1 read and the E2 write are X5-b2 and D9-3 work. Two owner additions on the rebase (the coordinator's order, 4 November 2026): (1) `IO_NOT_RELEASED` is un-held and registered at its table-position ordinal 23 (`not_released`, `after_change`, 403 `InvalidObjectState` by the kind's default rendering; no per-code override), its §6 Registered cell is `0.5` and the ordinals list gains the `0.5` state, because X5-c3 raises it; `io.v1.toml` then holds ten codes and the golden fixture moves position 23 from held to registered; (2) the `IO_NOT_FOUND` row states that the code is never listed in the `x-nv-stx-error-code` header, so a concealed miss and an own-scope miss render the same (SEAM-20 INV-ERR-06; nv-stx6's N1 on #601). `SEAM_VERSION` 0.5. No crash state, ack rule or numbered guard is added (the E2 precondition is stated with E2), and no [ARCH] statement changes |
| 0.6 | 5 November 2026 | X10a, publication audit (lane nv-stx6; XO assignment and IDs of 5 November 2026; nv-stx approves as SEAM-05 owner; plan `PLANS/implementation/notes/X10-seam18-0.15-audit-admission-plan.md` §12 item 8; HELD; [PROPOSED]), with SEAM-18 0.15. **§3.14 E11** names its event: SEAM-18 `io.object.published` (0x00020001, A1, namespace stream), whose `details` (`IoObjectPublished`: `commit_id`, `internal_generation`, `public_version_id`, `version_seq`) this seam owns. **The E11 rule, ruling (c):** publication audit is `required = true` in every namespace (MVP §20 L1438, "mandatory audit capture for the mutation"). The decision reads no policy, so it races no policy change, needs no SEAM-03 change, and writes one outbox row per publication. **INV-IO-48's failure half:** a full namespace outbox refuses the W6 transaction with SEAM-03 `MD_OUTBOX_BACKPRESSURE` (INV-MD-32), so nothing is published and no success or `AuditRef` is returned. The committed publication's `AuditRef` is its T1 outbox position, returned in SEAM-08 `AuditEvidence.persisted`. **§3.28**: the `audit.required` row covers every publication; revision 2 (nv-stx LOW-2) drops its stale "when the namespace audit policy requires it" for publications, since E11 is required in every namespace, and leaves the other transactions to SEAM-18 §3.6's `io` family row (SEAM-03 L841 says the same as the old text and is not part of this change). **§12** records the owed per-namespace rule (a') with nv-stx5's four conditions: G2 only with OD-MD-36's real record and a same-transaction `policy_generation` bump; fail closed at both layers, with DENY tests for wire 0 and an absent field; `NamespaceAuthorityView` field 10 and its decoder rule; `required` bound to the `PolicyGuardSet` snapshot. **CT-IO-61** (the INV-IO-48 DENY/PRESERVE pair) and **CT-IO-62** (`required` in every namespace) are added; the code is X10b. |
| 0.7 | 6 November 2026 | The pilot's key DELETE and multipart upload as the storage code runs them. Lane nv-stx6; code: #759 (DELETE, XO ruling R2), S1 (`PR/mpu-s1-storage`, Create, Abort, UploadPart) and S2 (`PR/mpu-s2-storage`, Complete and the GET of an assembled object), with the XO's multipart rulings (1)-(3) of 6 November 2026. All [PROPOSED]; contracts follow code (MASTER_PLAN PROCESS: pilot rule 3), and this row is the text those PRs owe. **§3.19, the pilot DELETE (a narrowed Unversioned row):** `nv_stx_object_io::pipeline::delete::delete_current` is one guarded CP-019 transaction. It departs from §3.19's Unversioned row in three ways. It records no tombstone generation, because the version is removed. The head's deletion state is an empty `current`. Of the guards §3.19 lists (G1, G2, G4, G10, G11, G13), the transaction itself checks only the bucket's versioning and the head's current generation against the token; authority rests on the token, verified at admission, and G4, G10 and G11 are not run, so no retention or legal hold is checked. Each of these is owed before DELETE leaves the pilot. The BucketRecord, read for update, must be Unversioned (else `ERR_UNSUPPORTED`, so the pilot never writes a delete marker); a bucket the context does not name, or one with no record, is `ERR_CONCEALED_NOT_FOUND`. The head, read for update, must name as current the generation the DELETE token binds (SEAM-08 `DeleteTarget.generation`): no head or an empty current is `IO_NOT_FOUND`, another current generation is `IO_PUBLISH_CONFLICT`. It removes the ObjectVersion, its order row and its release row, and rewrites the ObjectHead with an empty `current` and the same `last_version_seq`, so a later PUT continues the key's sequence (the #759 review HIGH: removing the head made the next PUT reuse sequence 1); a reader treats an empty `current` as no current version. The manifest pages, RecordDirectory rows and payload records stay for CP-017. The commit carries a `PublicationMarker` under the DELETE's own storage-minted `CommitId`; conflicts retry up to `PUBLISH_CONFLICT_RETRIES`. Owed: the `object.version-deleted` outbox event. **§3.17, multipart, each operation one guarded transaction with its own marker:** (a) Create (`create_upload`) writes MultipartUpload `Initiated`, expected absent, on an Unversioned bucket only (else `ERR_UNSUPPORTED`). It pins the context's principal as owner, its policy generation, the bucket context's pipeline generation and encryption profile, and the Dispatch's placement generation. Pilot stand-ins: no `WriterFenceRef`, provider profile generation 0, no requested-headers snapshot, no checksum algorithm, no staging lease or quota reservation. (b) Abort (`abort_upload`) marks an `Initiated` upload `Aborted`; its parts stay as unreferenced staging for CP-017, because `GuardedTxn` has no range scan, and every part reader refuses an upload that is not `Initiated`. (c) UploadPart streams as a PUT does (W1-W6 with permit match, G12 and the PUBLISH re-run), then `commit_part` reads the upload for update and writes, in one transaction, the part's manifest page 0, its RecordDirectory rows and MultipartPart `{part_number, part_generation, size, etag, staged_manifest_id}`. A retried part number commits generation g+1 (the Part replacement row), and a stored part whose body names another part number is `IO_INTEGRITY_FAILURE`. (d) Complete (`complete_upload`) runs C1-C8 in one transaction. C1: the bucket is Unversioned and this key's upload is `Initiated`. C2: the upload's pinned encryption profile and pipeline generation equal the context's; the current authority is the lb kernel's token at this request. A moved pipeline generation is `ERR_UNSUPPORTED`, since the pilot does not re-encode and §6's `IO_PIPELINE_REVOKED` is held; a changed encryption profile is `IO_INTEGRITY_FAILURE`. C3: each listed part's MultipartPart, read for update, exists and its ETag equals the listed one with one surrounding pair of quotes removed, else `S3_PART_INVALID`; a list not strictly ascending is `S3_PART_ORDER_INVALID`. C4: a non-final part below 5 MiB is `S3_PART_TOO_SMALL`, and a checked-u64 total above 50,000 GiB is `S3_ENTITY_TOO_LARGE`. C5: one SEAM-04 §3.13 ASSEMBLY root page names each part's own manifest (`staged_manifest_id`), its object range and the SHA-256 of its page 0, which Complete reads and checks; no payload is copied (INV-IO-24). C6 has nothing to run in the zero-plugin core. C7: the head, version, order and release rows are written as a PUT publication writes them, with the token-bound generation (E2 expected absent), the assembled length, the multipart ETag `"hex(md5(concatenated part MD5s))-N"` (SEAM-07 §3.11) and no `payload_sha256`. C8: the upload becomes `Completed`. (e) Every miss of the upload (absent, another key's, not `Initiated`) is the one concealed `ERR_CONCEALED_NOT_FOUND`, rendered `NoSuchUpload` by CP-021, so a request naming another key's upload learns nothing. (f) An undetermined commit of any of these is `IO_COMMIT_AMBIGUOUS` under its `CommitId`, never success. **§3.21, GET of an assembled object:** an ASSEMBLY root maps the requested range onto the part manifests in the same snapshot and at the one pinned generation (INV-IO-28). Each part page is checked against the digest the assembly records before any record read (SEAM-04 INV-PF-33), only the overlapping parts are planned, and with no `payload_sha256` the read is checked by record CRCs. **Pilot bounds and divergences:** more than 509 parts (one assembly page; multi-page assemblies are out of the pilot) and a zero-length final part (a part-manifest entry cannot be empty) are refused with `ERR_UNSUPPORTED`; a zero-length non-final part fails C4 first, `S3_PART_TOO_SMALL`. Over EXEC a disordered part list never reaches C3: SEAM-08 `validate_target` refuses it first, and object-io's `S3_PART_ORDER_INVALID` is its own guard for other callers. The "Retry of Complete after success" row is not yet implemented: a retried Complete after a lost answer meets a `Completed` upload and gets the concealed miss (S2 review MED; owed: reconcile by the upload record to `Completed{generation}`). Outbox events `upload.*`, `metering.evidence` and `audit.required` are not yet written. No INV, CT, OD or error code is added. Tests: object-io `delete_tests`, `multipart_tests` and `get_tests` (the assembly), and `put_tests::preserve_complete_then_get_round_trip` (real parts through `commit_part`, a real Complete, then a GET whole and across the part boundary) |
| 0.8 | 6 November 2026 | A single PUT above one inline page (PILOT; the XO's GO of 6 November 2026, after the b1 multipart run; lane nv-stx6; [PROPOSED]; contracts follow code, MASTER_PLAN PROCESS: pilot rule 3). OD-IO-03 (a) stays the bound for a manifest page and for a multipart part; a whole PUT is no longer refused at 16 records. **Admission (`engine::plan_put`):** with the full page width (`max_inline_records` = 16), a PUT up to `MAX_PUT_SIZE` = 5 GiB (S3's single-PUT limit, MVP §8 L578) is planned; above it is `S3_ENTITY_TOO_LARGE`; more than 509 × 16 records is `ERR_UNSUPPORTED`; a narrower configuration keeps the one-page `ERR_UNSUPPORTED`. Storage refuses a part above one page at accept, before any byte (`ERR_UNSUPPORTED`, as before). **Publication (`publication::publish`):** a PUT of at most 16 records publishes exactly as before (one root leaf page, its RecordDirectory rows, in the version transaction). Above 16, the caller passes one kernel-minted `ChunkIds{commit_id, manifest_id}` per 16 records (`chunk_count`; storage mints them at publish, SEAM-02 INV-DM-32); each chunk is staged first in its own CP-019 transaction: its root leaf page and its at most 16 RecordDirectory rows, all expected absent, with its own `PublicationMarker` (CP-019 requires a marker on every write commit), so every transaction's key count is bounded by the chunk width (INV-IO-04). Then the version transaction (unchanged §3.14 loop, G3, E2 expected absent, the PUT's marker) writes an ASSEMBLY root page (SEAM-04 §3.13) whose part entries name each chunk's manifest, its range and its page's SHA-256, exactly as a multipart Complete names parts, and writes no RecordDirectory row. The permit verdict still covers the whole object (G12), and field 21 `payload_sha256` is still the engine's whole-object SHA-256, so a whole-object GET checks it (`DigestVerified`); GET and CP-019 `ResolveRead` read the root as they read a multipart assembly (SEAM-05 0.7, SEAM-03 0.33). **Failure:** a chunk that fails to stage (a conflict, an undetermined chunk commit, a write refusal) ends the PUT `IO_CANDIDATE_ABANDONED` (definite, nothing published: the version transaction never began; never an unknown outcome to reconcile); a version-transaction failure ends as before. Either way the staged chunks are unreferenced staging, never visible (INV-IO-02); their reclaim is CP-017's and absent in the pilot (residual, as for an abandoned upload's parts, INV-IO-23). Precheck refusals (before any transaction): chunk identities given for 16 records or fewer, the wrong number of them, or one equal to the PUT's own commit or manifest or to another chunk's is `ERR_INTERNAL` (a wiring fault); more than 16 records with none is `ERR_UNSUPPORTED` (the part commit's path). Tests: `preserve_chunked_put_round_trip_one_gib` (1 GiB, 256 records, 16 chunks; root and entries checked; GET whole byte-equal with `DigestVerified` against a Python `hashlib` literal, and a range across the first chunk boundary), `deny_crash_after_a_chunk_leaves_only_unreferenced_staging` (chunk 2 undetermined: no head, version or PUT marker, chunk 1 staged; a restart with fresh identities publishes on the same store; every chunk staged then the version transaction conflicting past its retries: `IO_PUBLISH_CONFLICT`, nothing published), `deny_chunk_identities_that_do_not_fit`, and `deny_an_object_above_the_inline_bound` (rewritten for the new bounds). No INV, CT, OD, wire field or error code is added |
| 0.9 | 6 November 2026 | PILOT, lane nv-stx6 (the XO's GO of 6 November 2026; [PROPOSED]; contracts follow code, MASTER_PLAN PROCESS: pilot rule 3). A PUT of more records than one inline page (0.8's chunked PUT) writes its records on its own SEAM-04 0.14 stream lane (`PutSession` sets `WriteBatch.stream` to the PUT's staging lease). When the PUT ends, storage (`route_put`) releases the stream: kept when the PUT completed or its publication began (the outcome may be committed or open, so metadata may reference the records); when it was abandoned before publication began (cancelled mid-body, a refused window or `StreamEnd`, a refused permit), the storage kernel's RECLAIM scope names exactly the segments the PUT's own receipts name and CP-014 unlinks them. That is the INV-IO-23 rule (only unreferenced staging is reclaimed) applied at abandonment; no guard, effect, crash state or code changes. A failed release only logs (warn) and leaves the segments to CP-017; the PUT's answer is unchanged. Still left to CP-017: PUTs of one page or less, overwritten versions, multipart parts, and a crash between abandonment and the unlink. Tests: `services/nv-stx-storage` `deny_a_cancelled_chunked_put_names_its_stream_segments_for_reclaim`, `preserve_a_completed_chunked_put_and_a_one_page_put_reclaim_nothing`; SEAM-04 CT-PF-53. |
| 1.0 | 6 November 2026 | M0 freeze (operator decision 7b.2, 6 November 2026; WP-M0-23; `PLANS/implementation/M0-FREEZE-D20-BATCH.md`): the document as on main is the frozen 1.0 contract. The 8 open decide-by-M0 ODs of §12 take their recorded default as the interim contract (D20 batch, F51 form "Interim (M0 freeze, 6 November 2026): …"; the default text is unchanged). Header: schema paths not yet created move to the "Planned schemas" row; the Version and Status rows say frozen, no longer draft. No section, ID, code or default changed |
| 1.0 | 7 November 2026 | OD-IO-04 closed at M0 at its default, SHA-256 over the logical bytes, jointly with SEAM-08 OD-RPC-12, by WP-M0-10 evidence on the fsp01 BF3 (lane nv-stx7; `m0-crypto-bench-1`, #982: SHA-2 instructions present, 1.34 GB/s per A78AE core); BF4 NOT_AVAILABLE; clarified in place at 1.0 |
| 1.0 | 7 November 2026 | §3.21 (R6 verify) states that a namespace profile may turn off the whole-object `payload_sha256` check on GET (default ON); per-record CRC-32C still verifies every byte before it is sent (INV-IO-12), and the session reports DigestSkipped, never verified (XO ruling (b) of 7 November 2026; lane nv-stx8; code PR/get-digest-switch, [PROPOSED]); clarified in place at 1.0 |
| 1.0 | 8 November 2026 | §3.21: the GET whole-object `payload_sha256` check is OFF by default and ON per namespace (`namespace_profiles.get_whole_digest_on`; `get_whole_digest_off` retired and refused), a confidential namespace always verifies (`whole_digest_for`), storage logs the effective mode at startup; opted-in hashing runs on a fixed bounded pool (S6.10). Replaces 1.0-03's "default ON" sentence. Tests: `a_confidential_namespace_always_verifies_the_digest` (DENY+PRESERVE), `preserve_digest_gets_hash_on_a_fixed_pool_and_start_no_thread`, storage `config` tests. Lane nv-stx6, code #1113 (26623b2e4). P2: G12 for an alg-2 (CRC-32C, SEAM-08 bit 18) permit compares length and the worker's received CRC-32C; `payload_sha256` stays the engine's own SHA-256 (INV-IO-19 unchanged); OD-IO-04 note; PutObject only, UploadPart and COPY stay SHA-256. Tests: `g12_crc32c_matches_length_and_received_crc_and_keeps_the_engines_sha256`, `crc32c_permit_matches_the_combined_window_crcs_and_refuses_reordered_or_changed_bytes`, `crc32c_dispatch_refuses_a_sha256_permit`. Lane nv-stx6, code #1115 (d7bb3a509); [PROPOSED]; clarified in place at 1.0 |
| 1.0 | 8 November 2026 | #1099 (B3, lane nv-stx7): after the §4 table, the unresolved `Current` GET: INV-IO-29's worker order unchanged, R1's snapshot is the worker's admission snapshot (one timestamp for currency, guards and resolve), an unresolved GET's miss is `IO_NOT_FOUND` rendered as the concealed miss, the resolved generation pinned for the response (INV-IO-28), and H2 (the lb's `ResolvedHead.etag` is the plan's ETag on the resolved GET and COPY-source paths; no wire change). Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 9 November 2026 | Lane nv-stx3's rows of merged #1661 (S6.20 E3a + S4.6 tags), numbered by lane nv-stx: §3.29 `io.w7.after_ack` on the one-sync path fires after the 200 and before the background publication (armed per key prefix through `NVSTX_BED_FAILPOINTS`, compiled only with storage `dev-failpoints` + `bed-config-source`); §3.25 one-sync crash replay publishes with the carried `request_id` and `audit_event_id` (`OBJECT_META` v2), so the same T1 event, and a v1 carrier is reminted with one WARN; a tagged PUT is one-sync eligible, its tag set durable in the carrier before the 200, and a carried tag set that `tag_set_rule` refuses is `IO_INTEGRITY_FAILURE`, quarantined after 3 attempts. The one-sync ack `AuditRef` (E3b) is a forward note only. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 10 November 2026 | Merged #1760 (2558809ef): §3.14 states the as-built rule for E1's `ObjectHead.null_version`, set in the W6 transaction from the BucketRecord `versioning` read under the fence. Unversioned: the new generation. Enabled: the old head's null version carried (empty when none). Suspended: the new generation, plus one `Superseded` `gc.handoff` of the previous null version when it is non-empty and not the new generation; the old current stays readable. An absent bucket record or an unknown state keeps the new generation and hands nothing over; multipart Complete keeps the Unversioned rule (`publication.rs` `null_version_of`, `superseded_null`). Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 11 November 2026 | §3.25: SEAM-05 owner ruling (b) of 10 November 2026 as built by #1697 (S6.20 E3b-2, `bench_ack.rs`; INV-IO-45): with a PD TSO configured, commit times are raw TSO stamps, never lifted; a key's unfinished one-sync publications are ordered by raw stamp; every key writer that takes a commit time (normal-path PUT, CompleteMultipartUpload; writer-lock transactions fence without one) calls `fence_key_writer` first, waits (bounded, else `MD_AUTHORITY_UNAVAILABLE`, nothing written) for the key's answered publications, then takes its time through `KeyWriterFence::issue`, which refuses a time not strictly later than the key's highest answered stamp (`ERR_INTERNAL`, a bug-only path), never lifting it. One storage node's scope; the cross-node barrier orders other nodes. The E3b `AuditRef` forward note stays owed. Clarified in place at 1.0. [PROPOSED] |
| 1.0 | 16 November 2026 | Daily docs 20261116c: SEAM-05 rows whose code is on main, recorded as built; section text follows in the seam document. (§3.25, q79 condition 3; SEAM-05 owner nv-stx's ruling to nv-stx5 of 15 November 2026; code #2499, q79 slice 3) "The record's digest" that a one-sync carrier pins for each earlier record is the SHA-256, or, in OBJECT_META v7/v8 and CHUNK_LINK v2, the record's whole stored-payload CRC-32C bound with its record ID, locator and logical length (`record_id[16] ‖ locator[80] ‖ logical_length u64 ‖ payload_crc32c u32`, 108 bytes), taken from the record's DurabilityReceipt; the public encoders write only these forms, while v5/v6 and CHUNK_LINK v1 (SHA-256 entries) still decode and replay. Only raw carriers are held: `defer_single_record`, `defer_last_record` and `defer_chained` all refuse a sealed session and a copied body (the last two an erasure-coded one too), so no CRC entry ever names a keyed record. The crash replay (`entry_matches`) checks record ID, locator and length against the rebuilt receipt and then, for a CRC entry, the receipt's length and CRC and a fresh CRC-32C of the bytes read; any mismatch is `IO_INTEGRITY_FAILURE` and the carrier is held. The object digest, ETag, G12 and `payload_sha256` are unchanged. Forward-only: v7/v8 carriers are unreadable to builds before #2499. (§3.17 and the reclaim of coded parts, nv-stx5's S4.12 B1 with the SEAM-05 owner nv-stx's three conditions; code #2501) An UploadPart whose declared length is at most one stripe (k × record size) takes the coded plan as a whole PUT does, and its part commit writes the StripeDescriptor `0x25` row with the part row and the members' directory and owner rows; a larger part, or one at most the inline size, stays m + 1 copies. Reclaim finds parity per group (a whole PUT, or each part of an ASSEMBLY), and Abort, the upload gate and PartReplaced free a coded part's parity with the records they flip. A `0x25` row is deleted only with the version that owns its stripe (DELETE of that version, an unversioned overwrite, expiry; never a versioned overwrite, since `out_of_head` never holds in an Enabled bucket or for a Suspended bucket's non-null version), after the flips, in its own rechecked transaction, and only once no member of the stripe is still Protected; readers resolve the descriptor at their own snapshot (`get_ec::read_stripe` in the GET's snapshot), and a crash between the flips and the drop is swept by the handoff replay. (INV-IO-35 reading, agreed 16 November 2026 by nv-stx as SEAM-05 owner with nv-stx5 for SEAM-04/SEAM-03; doc comments on `Placement.placement_generation` and `ObjectMetaV1.placement_generation` landed with #2698) `placement_generation` is the namespace placement-policy generation at placement and is never bumped by relocation, compaction or repair; INV-IO-35's "commit a new generation before old locations are released" is met by the `put_if_revision` row revision, the new locator's `allocation_generation`, and reclaim releasing the old copy only after the commit plus the grace. Compaction needs no bump; the S4.12b R1 repairs keep the placement generation. (Read pipeline, lane nv-stx 15 November 2026; code #2511 c1948db57) A dropped or refused degraded GET issues no further member reads: `EcStripe::data` checks the window is live before each member read (test `s412b_a3_a_dropped_get_mid_rebuild_issues_no_member_read_after_the_drop`); plain, sealed and m + 1-copy windows already stopped. No new INV, CT or OD; clarified in place at 1.0. [PROPOSED] |
| 1.0 | 19 November 2026 | Daily docs 20261119: SEAM-05 rows whose code is on main, recorded as built; section text follows in the seam document. (1) §3.14 and the §4 alg-2 paragraph after INV-IO-19 (q143 = B, Rob's ruling of 16 November 2026; SEAM-05 owner nv-stx; code #2747): field 21 `payload_sha256` is storage's own SHA-256 of the stored logical bytes, whichever permit kind matched; it is empty when the session computed no SHA-256 and is never zeros or a value derived from a CRC-32C. The whole SHA-256 is computed for a SHA-256 permit (signed payload, SHA-256 trailer, COPY, UploadPart, direct PUT), an inline or one-stripe erasure-coded body (bound decided on the running byte total) and a PUT with a configured pre-publish gate; a CRC-32C permit's PUT above that bound computes none and its verdict keeps `Matched::Crc32c` (`PutReady::verdict_crc32c`, `crates/nv-stx-object-io/src/pipeline/put.rs:523`). A SHA-256 permit against a session that computed no SHA-256 never matches, so the PUT is refused, never published; a version with no `payload_sha256` gets no whole-object compare on GET. This replaces the 1.0-04 sentence "`payload_sha256` stays the engine's own SHA-256" for a CRC-32C permit above the bound. (2) §3.25 (SEAM-05 owner nv-stx's ruling of 16 November 2026, four conditions; S6.23 M6b-2, code #2703, which folded #2673): a released storage process whose commit meets its membership fence (`MD_INSTANCE_FENCED`) may still commit exactly one write set, the withdraw-only batch of its own pending acks (object-io `withdraw_given_up_only`), decided from the decoded write set alone (`providers/cp-019-tikv-metadata/src/fence_exemption.rs`, `withdraw_only`): every write is a put in the transaction's own namespace scope, no delete; each PublicationMarker `0x16` is expected absent and decodes `Abandoned`; each OutboxEvent `0x70` is expected absent, of class `audit.required` or `gc.handoff`, and names a marker's commit in the same set; an OutboxPartitionHead `0x71` comes only with an event; any other family, or a set with no marker, is refused `MD_INSTANCE_FENCED` with nothing written. INV-IO-33's kernel recheck stays the reclaim backstop. The SEAM-03 side is SEAM-03 1.0-35 (D3-c). No new INV, CT, OD or error code; clarified in place at 1.0. [PROPOSED] |
| 1.0 | 22 November 2026 | Operator ruling q182 (22 November 2026, 22:13 AEDT: "Accept per-upload server affinity"), standalone docs PR: the [ARCH] multipart routing line MVP §12 L916 is amended to the shipped design, and this seam's rows follow. Create and every later step of a multipart upload (UploadPart, Complete, Abort, and UploadPartCopy's part write) run on the storage server holding the upload; parts are not routed one by one. As built, in a pool of several targets that server is target 0's node until an upload can name its own node (E4b-2; lb `pick_create`, `pick_upload_step`). No code change. Rows changed: UploadPart ("any LB/storage node" becomes: any LB receives it, and it runs on the upload's server); "Part routing"; UploadPartCopy (source read on the source's holder, part written on the upload's server); CT-IO-51 ("no multipart affinity" becomes no PUT preference for multipart). |
| 1.0 | 23 November 2026 | Daily docs 20261123b. (1) §3.25 one-sync (S6.21 T1, SEAM-05 owner ruling of 22 November 2026; #3898, commit b8c47805d6): a compressed bucket's whole PutObject is answered one-sync. Its held record goes through the session codec (LZ4, or `none`), with OBJECT_META in the header, never keyed, under one fdatasync (`exec/put.rs` `one_sync_transforms`; `pipeline/put.rs` `holds_as_carrier`). Encryption, dedup, EC, chains and UploadPart are unchanged. (2) §3.25 replay condition 3 (q79; `exec/bench_replay.rs` `entry_matches`): the bytes read back must be as long as the receipt's stored length (before #3898, the logical length, which refused every compressed earlier record). A CRC entry still pins the logical length, and its CRC-32C is over the stored bytes. A SHA-256 entry needs stored == logical (raw only). This supersedes the 16 November row's "only raw carriers are held". No new INV, CT or OD; clarified in place at 1.0. [PROPOSED] |
| 1.0 | 24 November 2026 | Daily docs 20261124. Recorded as built, §3.25 (S6.21 gap 3d'; SEAM-05 owner rulings and the XO's final ruling, 23-24 November 2026; #4099, commit 0ed36b4671). (1) An UploadPart of 2..=16 records is answered one-sync only behind the new storage key `object_meta_one_sync_multipart_parts`, OFF when absent (q133, q172) and AND-ed with `object_meta_one_sync` and `object_meta_one_sync_multi_record`: its held last record carries OBJECT_META v5 with the part section (no format change), the replay re-stages the part only and never over an aborted or completed upload or a newer copy of the part number, and a Complete over an answered, unpublished part is held by the read barrier. With the key off, or for a conditional, compressed, encrypted or dedup part, or on a node bound into cross-server protection or an EC layout, the part stays two-sync. (2) INV-IO-45: the ordered-part supersede compare uses the stored row's order stamp, `part_generation.max(uploaded_ns) >= uploaded_ns` (a two-sync row's commit TSO, issued after the key writer's fence), so an answered, given-up one-sync part replayed at a later start no longer overwrites a later two-sync re-upload of the same part (the HIGH #4099 fixed, MP1 and C8b parts included). Owed (MED): a two-coordinator interleaving DENY test; the option-(A) wall-clock edge fails safe on the Complete's ETag. No new INV, CT or OD. [PROPOSED] |
<!-- nv-stx:seam-changelog end -->
