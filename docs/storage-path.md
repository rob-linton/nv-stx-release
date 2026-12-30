# A PUT, a lost reply and a restart

**Rob Linton** · Implementation notes for the 24 November 2026 snapshot

An application creates an object and loses the connection before it sees the reply. The application can ask whether the object exists now. A different question matters for recovery. **Did this particular write commit?** A later overwrite or DELETE can make those answers diverge.

This walkthrough traces a relayed, single-part `PutObject` into an unversioned bucket. Assume an initially absent key, a body stored as records and the condition `If-None-Match: *`. It uses the default setting for conditional writes. An unconditional write later in the guide shows how the answer changes when the service can acknowledge a durable record before publishing its metadata.

For measured costs and the limits of the restart experiments, see [When is an object written?](research/nv-stx.md). The source links below identify the relevant functions, schemas and assertions. A test link describes what the test checks. It does not establish that a particular build or deployment passed it.

## Keep three identities separate

| Identity | What it names | Where to follow it |
| --- | --- | --- |
| Bucket and key | The name a client resolves. Its head can change repeatedly. | [`ObjectHead`](../schemas/records/md/publication.v1.proto#L70-L85) |
| Generation | The proposed version of the object. Storage adopts the generation carried by the request. | [`PutTarget`](../schemas/rpc/v1/exec.proto#L403-L419) and [`ObjectVersion`](../schemas/records/md/publication.v1.proto#L108-L142) |
| `CommitId` | This attempt to publish that generation. Recovery checks the bucket, key and generation as well. | [`PublicationMarker`](../schemas/records/md/publication.v1.proto#L149-L156) and [`read_marker`](../crates/nv-stx-object-io/src/pipeline/reconcile.rs#L193-L228) |

The name tells a reader where to look. The generation pins what it will read. The commit ID lets a caller resolve an uncertain outcome without sending the object body again. The [durable state machine](../PLANS/architecture/seams/SEAM-05-object-io-protocol.md?plain=1#L278-L334) gives a fresh client PUT its own identity. Reconciliation of an existing attempt retains the original identity.

## 1. From the HTTP request to durable data

Follow the [seven write steps in SEAM-05 §3.8](../PLANS/architecture/seams/SEAM-05-object-io-protocol.md?plain=1#L336-L349). The steps describe dependencies. Window processing, record formation and persistence overlap.

**W1–W2 · Admission and ingest.** The load balancer passes the bucket, key, generation and object metadata to [`begin_put`](../services/nv-stx-lb/src/pipeline/relay.rs#L1984-L1998). After admission it [pumps the body and finishes the stream](../services/nv-stx-lb/src/pipeline/relay.rs#L2047-L2062). On storage, [`ingest_body`](../services/nv-stx-storage/src/exec/route_put.rs#L2819-L2848) uses a bounded queue to feed the writer. [Window credits and stream messages](../schemas/rpc/v1/exec.proto#L638-L706) control how much data can be in flight. Returning a credit means more transport capacity is available. An object can still fail at a later step.

**W3–W4 · Record formation and durability.** In the XFS provider, [`Lane::append`](../providers/cp-014-xfs-store/src/lane.rs#L977-L1005) writes a batch, waits for a flush covering the returned end offset, then stamps the batch's receipts. Several writes can share that flush. If it fails, the lane clears the output and refuses further appends. The [failed group sync test](../providers/cp-014-xfs-store/src/lane.rs#L3766-L3790) checks the effect on all writers sharing the failure. See [INV-PF-12](../PLANS/architecture/seams/SEAM-04-persistence-format.md?plain=1#L1795) and the [receipt contract](../PLANS/architecture/seams/SEAM-04-persistence-format.md?plain=1#L1267-L1282).

A receipt attests to persistence of a record. It says nothing about which generation the head names. For a large object, [`publish_scoped`](../crates/nv-stx-object-io/src/pipeline/publication.rs#L3216-L3232) can stage chunks in separate transactions before the final version transaction. For a small inline object, [the bytes can commit in the version row](../crates/nv-stx-object-io/src/pipeline/publication.rs#L2777-L2797) without a record directory entry. Treating every PUT as one segment append would obscure both cases.

**W5 · Final validation.** The [final permit](../schemas/rpc/v1/exec.proto#L698-L718) arrives after the stream end. [`PutReady::verdict`](../crates/nv-stx-object-io/src/pipeline/put.rs#L473-L494) compares the length and digest reported by the front end with the storage engine's own observations. A mismatch cannot produce the publication verdict. The [storage test for a different received body](../services/nv-stx-storage/src/exec/put_tests.rs#L1727-L1749) exercises that refusal. [INV-IO-19 and INV-IO-20](../PLANS/architecture/seams/SEAM-05-object-io-protocol.md?plain=1#L1552-L1553) state the underlying rule.

## 2. The instant the name changes

**W6 · Publish.** The [permit handler](../services/nv-stx-storage/src/exec/route_put.rs#L2625-L2689) selects the applicable path. With conditional early acknowledgement disabled, the create follows the ordinary path through [`PutExec`'s publication call](../services/nv-stx-storage/src/exec/put.rs#L2908-L2922) and [`MdPublisher::publish_within`](../services/nv-stx-storage/src/exec/route_put.rs#L347-L363). The outer loop in [`publish_scoped`](../crates/nv-stx-object-io/src/pipeline/publication.rs#L3224-L3295) opens a transaction and calls `attempt`.

1. [Read the head and proposed version for update](../crates/nv-stx-object-io/src/pipeline/publication.rs#L2691-L2729). Check whether this generation already exists. Evaluate the client condition against the head read in this transaction.
2. [Write the head at that revision](../crates/nv-stx-object-io/src/pipeline/publication.rs#L2777-L2797). Insert the version, ordering and release rows and the applicable manifest and record entries. A concurrent change to the head must be detected.
3. [Commit with the publication marker](../crates/nv-stx-object-io/src/pipeline/publication.rs#L3233-L3265). Return a publication outcome only for a confirmed commit. A transaction conflict returns to the evaluation loop. An undetermined commit leaves the loop for reconciliation.

Suppose another writer creates the key between the first read and commit. The transaction conflicts. The next attempt sees the competing head, so `If-None-Match: *` fails. A conflict on an unrelated guard can instead leave the condition true. Compare [a successful retry](../crates/nv-stx-object-io/src/pipeline/publication_tests.rs#L2122-L2147) with [the moved-head test](../crates/nv-stx-object-io/src/pipeline/publication_tests.rs#L2348-L2364). The difference between a conflict and a failed precondition is the point of [INV-IO-07](../PLANS/architecture/seams/SEAM-05-object-io-protocol.md?plain=1#L1540) and [INV-IO-52](../PLANS/architecture/seams/SEAM-05-object-io-protocol.md?plain=1#L1585).

**W7 · Answer.** On this path [storage checks the returned commit ID and generation](../services/nv-stx-storage/src/exec/put.rs#L2920-L2965) before completing the request. The [load balancer renders the result](../services/nv-stx-lb/src/pipeline/relay.rs#L2054-L2062). A subsequent [GET plan](../crates/nv-stx-object-io/src/pipeline/get.rs#L2590-L2625) resolves a generation from a metadata snapshot. It plans the record references and [drops the snapshot](../crates/nv-stx-object-io/src/pipeline/get.rs#L2786-L2811) before streaming. The [single-snapshot test](../crates/nv-stx-object-io/src/pipeline/get_tests.rs#L1282-L1308) and [release-state refusal test](../crates/nv-stx-object-io/src/pipeline/get_tests.rs#L2110-L2138) cover separate requirements. An object must resolve consistently and be eligible for release.

## 3. Which acknowledgement was lost?

There are three distinct places where a reply can disappear. The recovery action depends on who still has the original request.

| Lost reply | Who still knows the attempt? | What the code does |
| --- | --- | --- |
| Metadata store to storage executor | The executor has the commit ID and candidate generation. | [`PutExec::reconcile`](../services/nv-stx-storage/src/exec/put.rs#L2962-L3021) resolves the original attempt. A returned version has to belong to this commit and generation. |
| Storage executor to load balancer after the final permit | The front end still has the request's target and commit ID. | [`PutStream::uncertain`](../services/nv-stx-lb/src/pipeline/exec.rs#L3902-L3949) builds a [`Reconcile` request](../schemas/rpc/v1/exec.proto#L499-L520) for an uncertain ending. It sends the identity and asks for a fence if unpublished. |
| Load balancer to application | The application may have no response at all. | The service could already have committed. A subsequent client PUT starts another attempt. A GET shows the current state, which a later writer may have changed. See [SEAM-05 §3.25](../PLANS/architecture/seams/SEAM-05-object-io-protocol.md?plain=1#L1221-L1231). |

### When the marker is absent

For the ordinary, unanswered candidate, storage can resolve an absent marker by competing with the original transaction. [`reconcile::attempt`](../crates/nv-stx-object-io/src/pipeline/reconcile.rs#L315-L390) conditionally creates an `Abandoned` marker at the same key that publication must write as `Committed`. A successful withdrawal prevents that commit from landing later. If a conflict or another lost reply leaves the race undecided, the [bounded retry loop](../crates/nv-stx-object-io/src/pipeline/reconcile.rs#L260-L298) reads again. Absence alone proves neither outcome. This is the exclusion rule in [INV-MD-60](../PLANS/architecture/seams/SEAM-03-metadata-store.md?plain=1#L3318) and [INV-IO-44](../PLANS/architecture/seams/SEAM-05-object-io-protocol.md?plain=1#L1577).

The [storage RPC handler](../services/nv-stx-storage/src/exec/reconcile_serve.rs#L230-L274) also supports a read-only question. With fencing disabled it can answer `Pending` without writing a marker. The load balancer requests a fence for this uncertain PUT. [`reconcile_put`](../services/nv-stx-lb/src/pipeline/exec.rs#L484-L545) allows [at most three attempts within a shared ten-second budget](../services/nv-stx-lb/src/pipeline/exec.rs#L418-L423). This is a separate budget from the executor's in-request deadline.

| Result at the front end | Consequence for this PUT | Assertion to inspect |
| --- | --- | --- |
| Committed | Return HTTP 200. If a later change has removed the version, the marker can still establish success while the original ETag is unavailable. | [Superseded version](../services/nv-stx-storage/src/exec/reconcile_serve/tests.rs#L331-L365) and [response without an invented ETag](../services/nv-stx-lb/src/pipeline/reconcile_tests.rs#L283-L301) |
| Fenced | This attempt cannot publish. Return a retryable 503 with `Retry-After`. | [Fenced response](../services/nv-stx-lb/src/pipeline/reconcile_tests.rs#L211-L219) |
| Still unknown | Preserve `Effect::Unknown` and the commit reference internally. The S3 mapping tested here is HTTP 500 `InternalError`. An application seeing 500 cannot infer rollback. | [Unknown effect and mapping](../services/nv-stx-lb/src/pipeline/reconcile_tests.rs#L149-L164) and [no capable peer](../services/nv-stx-lb/src/pipeline/reconcile_tests.rs#L225-L238) |

The [non-fencing test](../services/nv-stx-storage/src/exec/reconcile_serve/tests.rs#L287-L305) and [fencing test](../services/nv-stx-storage/src/exec/reconcile_serve/tests.rs#L265-L286) are worth reading together. They begin without a published result and deliberately end with different rights to publish. [INV-RPC-07](../PLANS/architecture/seams/SEAM-08-lb-storage-rpc.md?plain=1#L1819) and [INV-ERR-13](../PLANS/architecture/seams/SEAM-20-errors-retries.md?plain=1#L2104) explain why a caller must preserve uncertainty across the service boundary.

## 4. A successful reply can precede publication

Now remove the condition and consider an eligible single-node PUT. The [`data-path` configuration defaults](../services/nv-stx-storage/src/config.rs#L917-L947) enable one-sync, multi-record and chained support. Conditional one-sync and multi-record one-sync for multipart parts default off. [`early_eligible`](../services/nv-stx-storage/src/exec/put.rs#L3276-L3338) still checks the individual request. A held writer lock, a pinned head, a durable quota reservation or an applicable pre-publication gate can require the synchronous path.

1. **Make the obligation durable.** The held record carries `OBJECT_META`, including the information needed to publish the candidate. [`early_answer`](../services/nv-stx-storage/src/exec/put.rs#L4155-L4183) waits for the record and this metadata to share a successful flush. A [fallback in the route](../services/nv-stx-storage/src/exec/route_put.rs#L2328-L2344) can still publish inline before returning success.
2. **Protect the next reader.** While the background publication is outstanding, [`read_barrier`](../services/nv-stx-storage/src/exec/bench_ack.rs#L3506-L3525) orders a read, DELETE or multipart completion behind earlier answered writes to the same key. The wait is bounded. The [ordering test](../services/nv-stx-storage/src/exec/bench_ack_tests.rs#L420-L454) and [later-arrival test](../services/nv-stx-storage/src/exec/bench_ack_tests.rs#L889-L919) show why unrelated later work must not keep extending an earlier reader's wait.
3. **Recover the right generation.** If the process stops after success, [`replay_one`](../services/nv-stx-storage/src/exec/bench_replay.rs#L1755-L1811) considers the head and ordering. For a candidate still needing a decision, it [reads the marker](../services/nv-stx-storage/src/exec/bench_replay.rs#L1940-L2003). A previous commit followed by a DELETE stays settled. A genuinely outstanding eligible write can [publish under its original identity](../services/nv-stx-storage/src/exec/bench_replay.rs#L2066-L2097), subject to the ordering and condition checks. The ordinary unanswered-write withdrawal rule would be wrong here.

The [first replay test](../services/nv-stx-storage/src/exec/bench_replay_tests.rs#L600-L620) covers an outstanding write. [The idempotence test](../services/nv-stx-storage/src/exec/bench_replay_tests.rs#L754-L771) runs replay again and then removes a head while retaining its marker. The third pass must leave that deletion intact. These are narrower claims than a proof of recovery across arbitrary cluster failures.

### Contract, runtime and test scope

[INV-IO-01](../PLANS/architecture/seams/SEAM-05-object-io-protocol.md?plain=1#L1534) states the ordinary publication-before-success rule. The same document describes [one-sync replay](../PLANS/architecture/seams/SEAM-05-object-io-protocol.md?plain=1#L1257-L1278) under `[PROPOSED]` and [a test point after the answer and before publication](../PLANS/architecture/seams/SEAM-05-object-io-protocol.md?plain=1#L1471). The exception has executable code. The general invariant alone therefore does not describe every enabled runtime path. A separate [benchmark-only mode](../services/nv-stx-storage/src/exec/bench_ack.rs#L1-L14) omits the recovery carrier entirely. Its throughput cannot support a crash-durability claim.

Database asynchronous commit is another independent choice. The [TiKV transaction options](../providers/cp-019-tikv-metadata/src/authority.rs#L4627-L4644) affect how a metadata transaction commits. One-sync changes when the service can answer relative to that transaction. The [performance and recovery paper](research/nv-stx.md) treats them separately. Its [restart ledger](research/nv-stx-restarts.csv) records 53 abrupt restarts with zero segments scanned. Those runs leave the cost of replaying an outstanding publication unmeasured.

## 5. When can the bytes go away?

An overwrite can publish a new head while an older generation still has readers. The [durable handoff](../crates/nv-stx-object-io/src/pipeline/gc_handoff.rs#L1-L13) records the reclamation event in the transaction that hides the old version. A lost reply cannot erase that event. The [reclaimer](../crates/nv-stx-object-io/src/pipeline/reclaim.rs#L1-L25) checks reachability and retirement delays before a segment is eligible for removal. Compare [the transaction test](../crates/nv-stx-object-io/src/pipeline/reclaim_tests.rs#L1717-L1744) with [the outbox consumer test](../crates/nv-stx-object-io/src/pipeline/reclaim_tests.rs#L1796-L1822). Removing a segment from live use and returning filesystem blocks are different measurements when segment files are recycled.

## The 26 contracts

The [seam registry](../PLANS/architecture/seams/README.md#3-registry) indexes the agreements between components. Its [authority rule](../PLANS/architecture/seams/README.md?plain=1#L5-L11) gives the architecture precedence over individual seam documents, and each document precedence over the summary. [The notation](../PLANS/architecture/seams/README.md?plain=1#L360-L373) distinguishes architectural requirements from engineering choices. [The catalogue](../schemas/workspace/seam-catalogue.toml#L10-L215) records the individual document versions. The table groups them by subject. Only a subset participates directly in the PUT above.

| Subject | Contracts |
| --- | --- |
| Workspace and types | [01 Workspace and crates](../PLANS/architecture/seams/SEAM-01-workspace-crates.md) · [02 Domain model](../PLANS/architecture/seams/SEAM-02-domain-model.md) |
| Storage and consistency | [03 Metadata store](../PLANS/architecture/seams/SEAM-03-metadata-store.md) · [04 Persistence format](../PLANS/architecture/seams/SEAM-04-persistence-format.md) · [05 Object I/O](../PLANS/architecture/seams/SEAM-05-object-io-protocol.md) · [06 Locking and fencing](../PLANS/architecture/seams/SEAM-06-locking-fencing.md) |
| Request and data paths | [07 S3 API](../PLANS/architecture/seams/SEAM-07-s3-api.md) · [08 Load balancer and storage RPC](../PLANS/architecture/seams/SEAM-08-lb-storage-rpc.md) · [09 Data transport](../PLANS/architecture/seams/SEAM-09-data-transport.md) · [10 Native FFI](../PLANS/architecture/seams/SEAM-10-native-ffi.md) |
| Placement and service boundaries | [11 Cluster topology](../PLANS/architecture/seams/SEAM-11-cluster-topology.md) · [12 Network topology](../PLANS/architecture/seams/SEAM-12-network-topology.md) · [13 Service identity](../PLANS/architecture/seams/SEAM-13-service-identity.md) · [14 Authentication and authorisation](../PLANS/architecture/seams/SEAM-14-authn-authz.md) · [15 Key provider](../PLANS/architecture/seams/SEAM-15-key-provider.md) |
| Extension and operations | [16 Plugin extension](../PLANS/architecture/seams/SEAM-16-plugin-extension.md) · [17 Management API](../PLANS/architecture/seams/SEAM-17-management-api.md) · [18 Telemetry and audit](../PLANS/architecture/seams/SEAM-18-telemetry-audit.md) · [19 Deployment and runtime](../PLANS/architecture/seams/SEAM-19-deployment-runtime.md) |
| Failure and capacity | [20 Errors and retries](../PLANS/architecture/seams/SEAM-20-errors-retries.md) · [21 Admission and quotas](../PLANS/architecture/seams/SEAM-21-admission-quotas.md) |
| Supporting services and platform | [22 Key management service](../PLANS/architecture/seams/SEAM-22-kms-service.md) · [23 Console distribution](../PLANS/architecture/seams/SEAM-23-console-distribution.md) · [24 Backup and recovery](../PLANS/architecture/seams/SEAM-24-backup-recovery.md) · [25 Billing and metering](../PLANS/architecture/seams/SEAM-25-billing-metering.md) · [26 NVIDIA platform](../PLANS/architecture/seams/SEAM-26-nvidia-platform.md) |
