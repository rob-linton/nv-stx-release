# When is an object written? Publication, acknowledgement and recovery in nv-stx

**Rob Linton**  
Technical case study · Experiments from 6–13 November 2026 · Implementation reviewed at 24 November 2026

## Abstract

After two minutes of small writes, a single stream of 1 MiB PUTs slowed from 55.00 to 42.03 objects per second. The mean time the server spent handling each request grew by 5.594 ms. Of that increase, 5.580 ms appeared in the metadata publication phase. Body processing actually got slightly faster. A second measurement explains why a fresh storage benchmark can miss this cost. A split in the metadata keyspace can put the keys of one publication in different regions, changing how the database commits them.

This paper follows one object through the storage and metadata paths, then examines two ways to shorten the wait for a successful response. An asynchronous database commit reduced the measured publication penalty. A later design allowed eligible writes to answer before metadata publication, which changed what recovery had to do with an absent commit marker. In 53 abrupt restarts the test found no lost acknowledged writes, yet every restart scanned zero outstanding segments. The evidence establishes a result for those restarts and leaves the cost of replaying outstanding work unanswered.

## 1. Three events in a PUT

Consider an unversioned object whose current contents are **A**. A writer sends **B**, while a reader requests the same key. Three events matter.

1. **Durability.** The storage provider has evidence that the records for B survived the required flush.
2. **Publication.** The metadata transaction has installed B as the current generation. A reader can now resolve its manifest.
3. **Acknowledgement.** The service has told the caller that the write succeeded.

In the ordinary record-backed path these events occur in that order. The write lane appends a batch to a segment and waits for a flush covering the end of the batch. A failed wait clears the receipts and takes the lane out of service. A successful wait establishes a fact about the records. The object name can still refer to A. [A1]

A manifest describes which records form a version, in order. A large write can stage its chunks in separate transactions. The final transaction reads the head and proposed version for update, evaluates the client's condition against that head, and writes the new head at the revision it read. It creates the version, release state and applicable manifest and directory entries, together with a marker identifying the publication. The inline path can put bytes in the version row itself. This distinction matters when counting storage operations. [A1]

The original design states that “Concurrent writes to one key serialize at the metadata publication point, with conditional requests checked transactionally.” A useful test in the source models a create-if-absent request. A competing writer inserts the head just before commit. On retry the condition fails and the losing candidate writes no marker. That is a specified test outcome. The test was inspected as source for this study. [A1]

For a record-backed GET, the engine resolves the version, release state and record references at one metadata timestamp. It drops that snapshot before streaming the records. The reader therefore has a plan for one generation. Reclamation must also keep the referenced bytes available for as long as readers can need them. [A1, A5]

## 2. Method and scope

This is a retrospective analysis of versioned implementation files, benchmark reports, phase summaries and per-run verdicts. No experiment was rerun. The code snapshot postdates the experiments. Each result below belongs to the build and workload described in its original record. The later code explains the design and its evolution.

The main performance series used a single x86 host with the TiKV transactional store and its placement driver (PD) on loopback. The object pool was a directory on an ext4 root volume backed by gp3 block storage. Each sequence began from reset state. This was a development setup. The later XFS restart series used a different machine and storage layout. [P1, R6]

The client, Warp, issued a single stream of 1 MiB PUTs, then 64 KiB PUTs at concurrency 32, then another single stream of 1 MiB PUTs. After five minutes idle it repeated the single stream. The second baseline also advanced the database garbage-collection safe point, waited five minutes and measured again. The target for each active interval was 120 seconds. Warp's averaging windows were 117–118 seconds. The fresh interval also included a separate reference-store pass. [P1–P4]

The phase analysis selects successful PUTs with a unique front-end request span, one storage PUT and the required subordinate spans. It partitions the server interval into contiguous phases. **Body** includes data transfer and the record writes it overlaps. **Publish** measures the metadata publication span. **Root** is the full server request span. Driver throughput and server span time have different boundaries. The record-write span overlaps the body interval, so adding it again would double count work. The trace spools were too large for the original archive. The retained phase summaries permit arithmetic checks but cannot recover excluded traces. [P1]

## 3. Where the additional time went

**Table 1.** Single-stream 1 MiB PUTs. Times are means in milliseconds except for the final column. B2 is the instrumented baseline and AC is the asynchronous-commit build. The number of PUTs counts qualifying server traces. [P3, P4]

| Series and state | PUTs | Objects/s | Body | Publish | Root | Root p99 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| B2 fresh | 6,592 | 55.00 | 7.212 | 6.209 | 17.673 | 31.267 |
| B2 after load | 5,041 | 42.03 | 7.071 | 11.789 | 23.267 | 36.201 |
| B2 after idle | 5,064 | 42.24 | 7.046 | 11.739 | 23.162 | 34.189 |
| B2 after collection | 5,091 | 42.49 | 6.995 | 11.726 | 23.038 | 35.859 |
| AC fresh | 6,800 | 56.74 | 6.970 | 5.980 | 17.119 | 31.209 |
| AC after load | 6,162 | 51.42 | 7.106 | 7.513 | 18.939 | 33.123 |
| AC after idle | 6,225 | 51.90 | 7.162 | 7.257 | 18.741 | 32.280 |

![Breakdown of mean server time for the four fresh and after-load windows in Table 1](publication-time.svg)

The two baseline sequences agree on the direction and approximate size of the change. The first went from 55.66 to 41.94 objects/s, down 24.6% using the reported means. The second fell 23.6%. For B2 the change in mean server time can be reconstructed directly from Table 1. [P2, P3]

| Contribution | After load minus fresh |
| --- | ---: |
| Body | −0.141 ms |
| Publish | +5.580 ms |
| All remaining phases combined | +0.155 ms |
| **Total** | **+5.594 ms** |

An independent transaction summary puts mean time inside the commit step at 4.645 ms fresh and 10.166 ms after load. This is a second view of the same delay. The two measurements must not be added. Advancing the safe point reduced the reported database key count from 2.51 million to 1.84 million. The publication delay persisted. Pending compaction bytes were zero at the sampled boundaries. These observations weaken the explanations based on accumulated versions or outstanding compaction in this run. [P1, P3]

### The slowest requests tell a different story

For the slowest 1% of B2 requests, selected by **whole-request duration**, mean body time was 20.35 ms fresh and 20.32 ms after load. The corresponding publication means were 8.04 and 13.39 ms. Even after publication became the largest component of the average request, body time remained the larger component among the slowest requests. An investigation of the shift in the mean and an investigation of the slowest responses would start in different places. Adding individual phase percentiles would lose this distinction. [P3]

### Why the position of a split matters

TiKV divides its ordered keyspace into regions. If the entire write set fits in one eligible request, the database can commit it during the initial write phase, called prewrite. A split **between keys changed by one publication** can remove this option even on one physical host. A split outside that range can leave it available. [A3, P5]

B2 went from 5 to 13 reported regions. Before conditioning, the database counted 11,824 prewrite commands and no separate commits. Afterwards it counted 23,557 prewrites and 32,261 commits. The ratio of 1.37 describes database commands across the interval, including background work. It is neither the number of transactions per PUT nor a probability. [P1, P3]

A separate instrumented experiment recorded the number of regions touched by each prewrite. In one 1 MiB interval it saw 246–273 one-phase commits per second before a split. Afterwards it saw zero and 248–267 two-phase commits per second. In a comparison where the split fell outside the publication's keys, one-phase commit remained available. The authors retracted an earlier claim that one variant simply caused more splits when region-count samples disagreed with PD's lists. The per-commit evidence survived that correction. Why the split landed in a particular place remained open. [P5]

### What asynchronous commit changed

With asynchronous commit, eligible transactions can take effect once every participating region accepts the prewrite with a valid commit timestamp. Later commit messages perform cleanup. An ineligible transaction or a region declining that protocol can still require the ordinary two-phase path. This distinction explains why a separate commit command can still be counted after work has left the caller's critical path. [A3]

Relative to each build's fresh state, the publication penalty went from 5.580 ms to 1.533 ms, a reduction of 72.5%. Throughput after load was 22.3% higher in AC than B2. AC still ran 9.4% below its own fresh rate. The two sequences ended with 12 and 13 regions, respectively. AC also included a change to the first lock timestamp, and both lock and read times fell. The full difference cannot be attributed to asynchronous commit alone. [P1, P3, P4]

A separate 64 KiB comparison ran the builds in A–B–B–A order. During seconds 180–360 at concurrency 32, the two baseline rates were 712.0 and 715.9 objects/s. The asynchronous build reached 970.9 and 973.9. The reference workload moved 1.5% between its two runs. This corroborates the direction under sustained load. It measures a different object size and concurrency. [P6]

A data-path experiment gave a negative result. For a 64 MiB PUT, collecting the record flushes into a single synchronisation per object gave 4.76 and 4.67 objects/s against 4.73 and 4.66. The recorded conclusion was “no gain (+0.4 %).” The single-record control drifted from 1,109.04 to 603.80 objects/s during the sequence. This trial concerned batching data writes. The next design changed the timing of the client's answer. [P7]

## 4. What an absent marker means after a failure

The ordinary path treats a conflict and an unknown commit outcome differently. A conflict permits a fresh evaluation against the current head. A lost reply can mean the update is already committed. Repeating it could create a second outcome. [A2]

An executor that has yet to answer and is the candidate's only publisher can try to withdraw the candidate. It reads the commit marker. If absent, it attempts to write an abandonment marker conditional on the key still being absent. The original commit competes for that same key. If the commit wins, reconciliation reads its result. If neither outcome can be established by the deadline, the request remains ambiguous. As the implementation puts it, “absence never proves a failure.” [A2]

The later single-node early-answer design changes the obligation. An eligible record carries the metadata needed for recovery through the same durable flush as its data. The service can answer while publication is still pending. It must order writers and hold a subsequent read behind relevant earlier answers. A bounded wait can return a retryable error. The barrier described here is local to the serving process. [A4]

**Figure 1.** Two possible histories for an ordinary unversioned PUT of B. The dashed interval is work that can survive a crash as an outstanding obligation. [A1, A2, A4]

```text
Time runs left to right

Publish before answer
    durable B ───────► commit head B + marker ───────► answer
                               │
                        reply can be lost
                               └──► resolve the original commit ID

Answer before publication
    durable B + recovery metadata ──► answer ┄┄┄┄┄┄► commit head B + marker
                                            │
                                      crash here
                                            └──► check head and marker
                                                 replay if still owed
```

After an early answer, blindly withdrawing a candidate whose marker is missing could discard an acknowledged write. Recovery instead reads the marker without changing it and considers the generation and ordering of the head. An already settled publication must stay settled even if a DELETE subsequently removed the object. An outstanding eligible write can be published with its original identity. The diagram omits versioned buckets, multipart completion and conditional replay, which have additional rules. [A4]

## 5. What the failure tests observed

### Unknown outcomes and interrupted processes

Outage tests initially recorded no evidence of executing the ambiguous-commit path. A follow-up deliberately made the commit result unknown before execution or after commit but before the reply. The first driver run failed to collect a verdict. The second settled all five forced cases through the S3 path. A committed create and overwrite returned 200 and read back the expected bodies. A committed DELETE returned 204 and read back absent. The withdrawn create and DELETE returned 503 and left the previous state intact. These were injected outcomes on a development build. The original report also records incomplete build provenance. [R1]

A separate recovery matrix interrupted the metadata store, placement driver or storage service during writes and deletes. Eight workers each operated serially on one key. After three cycles per cell, the driver checked final contents against the last acknowledgement, allowing an alternative state from an unanswered operation. Across the 18 completed cells in both series, none needed that allowance and none had an unread key. [R2, R3]

| Series | Completed cells | Recovered cycles | PUT 200 | DELETE 204 | HTTP 503 | DELETE 500 | Transport errors | Final mismatches |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Initial | 10 | 30 | 40,663 | 16,234 | 4,847 | 8 | 21,250 | 0 |
| After error-mapping fix | 8 | 24 | 25,122 | 10,090 | 7,913 | 0 | 24,743 | 0 |

One additional placement-driver cell ended in a harness failure and provided no verdict. Four completed initial cells failed the HTTP criterion despite correct final contents. Follow-up tracing identified a metadata conflict being translated into an internal error. Its underlying cause remained uncertain. The repeat covered storage and TiKV only. Restarting storage also interrupted the front end, which accounts for the reported transport errors. These counts cannot establish continuous availability or the ordering of every intermediate write. [R2, R3]

### Abrupt restarts with early answers enabled

A later single-host Arm run used XFS on a separate 200 GiB gp3 volume. The nine groups included guest power-offs, hypervisor stops, metadata delay, multipart uploads and larger objects. The records contain **53 restarts, 11,376 acknowledged PUTs, 150 completed multipart writes and 1,635 acknowledged DELETEs**. Every restart showed filesystem recovery. Storage retained writes the block service had already acknowledged. This experiment did not interrupt power to the backing storage. [R6]

Every start reread the keys written so far in its group. The checker accepted an unanswered write's body if it had landed. Seven such matches appear across the final group verdicts. The ledger records 40 HTTP 503 responses, all under added metadata delay. It reports no lost acknowledged write, reappearing deleted body, corrupt body or unread key. The build enabled early answers, but the per-request route was not logged. The report assigns the larger multi-record and chunked PUTs to the ordinary path on that build. [R6]

**Every one of the 53 start records reports zero segments scanned.** The recovery floor let startup skip settled segments. From process start to data-ready the recorded range was 62–69 ms. No cut left an unpublished tail for this test to recover. The original finding, “The scan follows the unpublished tail: NOT DEMONSTRATED,” is central to interpreting those times. They cannot predict replay latency with even one outstanding publication. [R6]

### Correct reads can coexist with retained storage

The forced-ambiguity run also exposed superseded versions whose cleanup notification was lost with a reply or a process restart. The later design put a durable reclamation event in the transaction that made the version obsolete. A consumer checks reachability before retiring records. In two early restart trials block counts stayed unchanged for 65 seconds of idle time. They returned to baseline within 64 seconds of the first subsequent request in that namespace. [A5, R1, R4]

A subsequent build recycled segment files. The original harness treated a file leaving the live directory as space returned. The researchers corrected the harness and reanalysed the first run from saved samples. They split the acceptance criterion **after seeing the data**. Both readings are necessary. [R5]

| Trial | Live blocks before waiting | Live blocks at end | Blocks in all segment files at end |
| --- | ---: | ---: | ---: |
| Overwrite, abort, delete and cancellation | 192,712 | 0 | 188,664 |
| First restart | 252,192 | 0 | 272,720 |
| Second restart | 449,000 | 0 | 457,208 |

The counts use filesystem `st_blocks`. The restart rows begin just after interruption. Both reached zero live blocks 3,726 seconds after the post-restart request. Up to five files per allocation group remained available for reuse, within the reported limit of eight. The test established retirement from live use. Allocated blocks remained on disk, and an unexplained decrease of 4,048 blocks in the first run was never attributed conclusively. [R5]

## 6. Limits and a discriminating follow-up

The measured publication penalty is a result for a specific client, key distribution, database state and storage stack. Thousands of requests within one sequence share the same machine and evolving metadata. They do not provide thousands of independent replications. The available runs support descriptive differences without a confidence interval for other installations. Neither the conditional-write test nor the final-state checks constitute a proof of linearizability under arbitrary concurrency.

A follow-up should independently vary two quantities that the existing experiments could not separate. First, hold the object workload fixed and place a region boundary inside or outside the publication write set. Record per-transaction region counts and the actual commit protocol. Second, hold the settled pool size fixed while varying the number of acknowledged yet unpublished writes at restart. Record records and segments visited, time to readiness, read-back results and whether a later DELETE remains effective. A zero-tail run supplies the intercept for that measurement. The slope remains unknown.

## Evidence and references

[Recalculate the aggregate results](check_results.py) · [Source walkthrough](../storage-path.md) · [Architecture](../architecture.md)

The [PUT data](nv-stx-put.csv) preserve the client windows, phase means, percentiles, slowest-request group means and transaction counters. Empty fields indicate unavailable measurements. The [restart ledger](nv-stx-restarts.csv) separates ordinary PUTs from multipart completions. Its final verdict counts are cumulative within a group. The studies use different builds and must be interpreted separately.

The following references identify original project records in the 24 November snapshot. Line ranges refer to those records. The [source walkthrough](../storage-path.md) links to the implementation. Raw operational logs and private repository links are excluded from this edition.

| ID | Original record and location |
| --- | --- |
| A1 | `MVP-ARCHITECTURE.md` §9, lines 588–607. Storage `lane.rs` 977–1005. Object I/O `publication.rs` 2691–2729, 2777–2797, 3216–3295. `publication_tests.rs` 2348–2364. `get.rs` 10–13, 2590–2625, 2790–2811. |
| A2 | Object I/O `reconcile.rs` 1–13, 260–298, 315–390. `reconcile_tests.rs` 123–149, 181–210, 277–294. |
| A3 | TiKV provider `authority.rs` 4627–4644 and the project's vendored TiKV Rust client `transaction.rs` 1446–1476, 1490–1535, 1591–1609, 1720–1747. |
| A4 | Storage execution `bench_ack.rs` 1–9, 24–41. `bench_replay.rs` 1–15, 1755–1811, 1940–2010. `put.rs` 3276–3308, 3789–3806. |
| A5 | Object I/O `gc_handoff.rs` 1–13 and `reclaim.rs` 1–25. |
| P1 | 7 November, 1 MiB PUT publication attribution, report lines 1–42, 65–113, 129–130. `phase_split.py` 46–83 and `degr_stats.py` 34–53. |
| P2–P4 | Same series, runs 49, 50 and 51 respectively. Warp PUT reports 5–7. Transaction tables 1–6. Run 50 phase summary 1–68 and run 51 phase summary 1–51. |
| P5 | One-phase commit split diagnostic, report 8–47, 74–89, including the correction to the region-count comparison. |
| P6 | 7 November, warm asynchronous commit comparison, report 1–11, 25–40. |
| P7 | 7 November, single-flush PUT comparison, report 1–23, 27–65. The original experiment was dropped. |
| R1 | 6 November, metadata outages, report 17–31, and forced ambiguous commits, report 7–56, 63–84. |
| R2 | 6 November, recovery matrix, report 3–15, 40–76, 83–101. `cells.txt` 1–13 and `client-smoke.py` 293–354, 372–401. |
| R3 | 6 November, closing run after the error-mapping correction, report 1–18, 23–42, 61–76 and `cells.txt` 1–8. |
| R4 | 7 November, durable handoff, report 18–28, 58–78, 147–154. |
| R5 | 13 November, generic build handoff repeat, report 8–32, 64–89, 105–138 and `samples-compact.tsv` 1–28. |
| R6 | 12 November, power cuts with deletes and the startup scan, report 7–24, 34–45, 54–126, 143–151. `summary.jsonl` 1–9, `cuts.compact.jsonl` 1–53 and `boot-replay-evidence.tsv` 6–58. |
